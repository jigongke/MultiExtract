"""Adapters for authenticated S.S.E. and PEA file containers."""

import ctypes
import os
import shutil
import subprocess
import time
from ctypes import wintypes
from pathlib import Path
from tempfile import TemporaryDirectory


DECRYPTION_LABELS = {"enc": "S.S.E. (.enc)", "pea": "PeaZip (.pea)"}
SSE_MAGIC = b"SSEFE"


class DecryptionError(Exception):
    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind


def encrypted_format(header):
    if header.startswith(SSE_MAGIC):
        return "enc"
    if header[:1] == b"\xea" and header[1:2] in (b"\x01", b"\x02"):
        if header[10:16] == b"\0\0POD\0":
            return "pea"
    return None


def program_roots():
    for variable in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        value = os.environ.get(variable)
        if value:
            folder = Path(value)
            yield folder / "Programs" if variable == "LOCALAPPDATA" else folder


def _first_executable(candidates):
    for path in candidates:
        if path and Path(path).is_file():
            return str(Path(path).resolve())
    return None


def _java_executable():
    name = "java.exe" if os.name == "nt" else "java"
    java_home = os.environ.get("JAVA_HOME")
    bundle = "Paranoia File & Text Encryption"
    roots = [*program_roots(), Path.home() / "Desktop"]
    if os.environ.get("USERPROFILE"):
        roots.append(Path(os.environ["USERPROFILE"]) / "Desktop")
    return _first_executable([
        os.environ.get("MULTIEXTRACT_JAVA"),
        Path(java_home) / "bin" / name if java_home else None,
        *(root / bundle / "runtime" / "bin" / name for root in roots),
        shutil.which(name),
    ])


def _pea_executable():
    name = "pea.exe" if os.name == "nt" else "pea"
    return _first_executable([
        os.environ.get("MULTIEXTRACT_PEA"),
        *(root / "PeaZip" / name for root in program_roots()),
        shutil.which(name),
    ])


def _pea_dialog_visible(pid):
    """Some Pea versions display a blocking error dialog even in HIDDEN mode."""
    if os.name != "nt":
        return False
    user32 = ctypes.WinDLL("user32")
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = (callback_type, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    found = False

    @callback_type
    def inspect(hwnd, _):
        nonlocal found
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            window_class = ctypes.create_unicode_buffer(32)
            user32.GetClassNameW(hwnd, window_class, len(window_class))
            if window_class.value == "#32770":
                found = True
                return False
        return True

    user32.EnumWindows(inspect, 0)
    return found


def _run_decryptor(args, fmt, cwd, env, stop_event, timeout):
    if stop_event.is_set():
        raise DecryptionError("cancelled", "用户取消操作")
    try:
        proc = subprocess.Popen(
            args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        # Omit the command line, especially the passphrase required by Pea.
        raise DecryptionError("start", f"无法启动 {DECRYPTION_LABELS[fmt]}（系统错误 {exc.errno}）") from None
    deadline = time.monotonic() + timeout
    try:
        while True:
            if stop_event.is_set():
                raise DecryptionError("cancelled", "用户取消操作")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DecryptionError("timeout", f"{DECRYPTION_LABELS[fmt]} 解密超时")
            try:
                return proc.wait(timeout=min(0.25, remaining))
            except subprocess.TimeoutExpired:
                if fmt == "pea" and _pea_dialog_visible(proc.pid):
                    raise DecryptionError("failed", "PeaZip 报错，请核对密码、分卷是否齐全及文件完整性")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def decrypt_container(fmt, source, destination, password, stop_event, stage_input, timeout=3 * 60 * 60):
    """Decrypt in a private staging directory and publish only verified output."""
    source = Path(source).resolve()
    destination = Path(destination).absolute()
    env = os.environ.copy()

    if fmt == "enc":
        java = _java_executable()
        jar = Path(__file__).resolve().parent / "sse" / "ssefenc.jar"
        if not java or not jar.is_file():
            raise DecryptionError("missing", "需要 Java 11 或以上版本及随软件附带的 S.S.E. 解密组件")
        if not password:
            raise DecryptionError("password_required", "请填写这一层的 .enc 解密密码")
        # The secret is passed to the Java child only, never in the command line.
        env["_MULTIEXTRACT_SSE_PASSPHRASE"] = password
        invoke = [java, "-Djava.awt.headless=true", "-Xmx2g", "-jar", str(jar),
                  "dec", "--no-repair", "--password-env", "_MULTIEXTRACT_SSE_PASSPHRASE"]
    else:
        pea = _pea_executable()
        if not pea:
            raise DecryptionError("missing", "未检测到 PeaZip 的 pea.exe，请安装 PeaZip 后重试")
        invoke = [pea, "UNPEA"]

    with TemporaryDirectory(prefix=".decrypt-", dir=destination.parent) as tmp:
        staging = Path(tmp)
        output = staging / "output"
        if source.suffix.lower() != "." + fmt:
            renamed = staging / source.with_suffix("." + fmt).name
            stage_input(source, renamed)
            source = renamed
        if fmt == "enc":
            output.mkdir()
            args = invoke + ["-o", str(output), str(source)]
        else:
            # UNPEA creates the named directory itself.
            args = invoke + [str(source), str(output), "RESETDATE", "RESETATTR",
                             "EXTRACT2DIR", "HIDDEN", password or "", "NOKEYFILE"]
        code = _run_decryptor(args, fmt, staging, env, stop_event, timeout)
        if stop_event.is_set():
            raise DecryptionError("cancelled", "用户取消操作")
        if fmt == "enc" and code == 3:
            raise DecryptionError("failed", ".enc 密码错误或文件格式无效")
        if fmt == "enc" and code in (6, 7):
            raise DecryptionError("failed", ".enc 文件完整性校验失败")
        if code != 0:
            raise DecryptionError("failed", f"{DECRYPTION_LABELS[fmt]} 解密未成功（退出码 {code}）")

        if output.is_symlink() or output.is_junction():
            raise DecryptionError("failed", "解密工具输出目录无效")
        files = []
        for item in output.rglob("*"):
            if item.is_symlink() or item.is_junction():
                raise DecryptionError("failed", "解密结果含链接，未发布产物")
            if item.is_file():
                files.append(item.relative_to(output))
        if not files:
            raise DecryptionError("empty", "解密工具未产出文件，请核对密码和文件完整性")
        if stop_event.is_set():
            raise DecryptionError("cancelled", "用户取消操作")
        output.rename(destination)
        return [str(destination / part) for part in sorted(files)]
