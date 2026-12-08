"""Adapters for authenticated S.S.E. and PEA file containers."""

import ntpath
import os
import shutil
import stat
import subprocess
import time
import zipfile
import zlib
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory


DECRYPTION_LABELS = {"enc": "S.S.E. (.enc)", "pea": "PeaZip (.pea)"}
SSE_MAGIC = b"SSEFE"
SSE_ALGORITHMS = (
    "AES-256", "RC6-256", "Serpent-256", "Blowfish-256", "Twofish-256",
    "GOST28147-256", "Blowfish-448", "Threefish-1024", "SHACAL-2-512", "Paranoia C4",
)
SSE_ASSETS = Path(__file__).resolve().parent / "sse"
SSE_PASSWORD_ENV = "_MULTIEXTRACT_SSE_PASSPHRASE"
_windows_reserved = getattr(ntpath, "isreserved", lambda name: PureWindowsPath(name).is_reserved())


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


def _sse_command(source):
    helper = SSE_ASSETS / "native" / "SseDecrypt.exe"
    jar = SSE_ASSETS / "ssefenc.jar"
    if os.name == "nt" and helper.is_file():
        try:
            with source.open("rb") as stream:
                header = stream.read(7)
        except OSError as exc:
            raise DecryptionError("failed", "无法读取 .enc 文件头") from exc
        if len(header) < 7 or not header.startswith(SSE_MAGIC):
            raise DecryptionError("unsupported", ".enc 文件头不完整或不是 S.S.E. 格式")
        version, algorithm = header[5], header[6]
        if version in (3, 4) and algorithm < len(SSE_ALGORITHMS):
            return [str(helper)], True
        if not jar.is_file():
            name = SSE_ALGORITHMS[algorithm] if algorithm < len(SSE_ALGORITHMS) else "未知算法"
            raise DecryptionError("unsupported", f"检测到 S.S.E. v{version}，{name}（算法 0x{algorithm:02X}）；"
                                                 "无 Java 解密暂不支持该组合，可试用 v3.5.15")

    if jar.is_file():
        java = _java_executable()
        if java:
            return [java, "-Djava.awt.headless=true", "-Xmx2g", "-jar", str(jar),
                    "dec", "--no-repair", "--password-env", SSE_PASSWORD_ENV], False
        raise DecryptionError("missing", "源码版的 S.S.E. 解密组件需要 Java 11 或以上版本")
    raise DecryptionError("missing", "未找到 .enc 解密组件，请重新下载程序")


def _extract_sse_zip(archive, output, stop_event):
    try:
        with zipfile.ZipFile(archive) as package:
            for member in package.infolist():
                name = member.orig_filename
                parts = (name[:-1] if member.is_dir() else name).split("/")
                kind = stat.S_IFMT(member.external_attr >> 16)
                if ("\\" in name or any(part in ("", ".", "..") or _windows_reserved(part) for part in parts)
                        or kind not in (0, stat.S_IFDIR if member.is_dir() else stat.S_IFREG)):
                    raise DecryptionError("failed", ".enc 内含不安全的文件路径或链接，未发布产物")
                if stop_event.is_set():
                    raise DecryptionError("cancelled", "用户取消操作")
                target = output.joinpath(*parts)
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with package.open(member) as src, target.open("xb") as dst:
                    while chunk := src.read(1024 * 1024):
                        if stop_event.is_set():
                            raise DecryptionError("cancelled", "用户取消操作")
                        dst.write(chunk)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        raise DecryptionError("failed", "无法提取已验证的 .enc 内容，请检查文件格式和可用磁盘空间") from exc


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
        # Do not expose child process arguments in user-facing exceptions.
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
                continue
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def decrypt_container(fmt, source, destination, password, stop_event, stage_input, timeout=3 * 60 * 60):
    """Decrypt in a private staging directory and publish only verified output."""
    source = Path(source).resolve()
    destination = Path(destination).absolute()
    env = os.environ.copy()
    native_sse = False

    if fmt == "enc":
        if not password:
            raise DecryptionError("password_required", "请填写这一层的 .enc 解密密码")
        invoke, native_sse = _sse_command(source)
        # The secret stays out of the command line for both S.S.E. backends.
        env[SSE_PASSWORD_ENV] = password
    else:
        pea = _pea_executable()
        if not pea:
            raise DecryptionError("pea_missing", "未检测到 PeaZip 的解密组件，请安装 PeaZip 后重试")
        if not password:
            raise DecryptionError("password_required", "请填写这一层的 .pea 解密密码")
        invoke = [pea, "UNPEA"]

    with TemporaryDirectory(prefix=".decrypt-", dir=destination.parent) as tmp:
        staging = Path(tmp)
        output = staging / "output"
        if not native_sse and source.suffix.lower() != "." + fmt:
            renamed = staging / source.with_suffix("." + fmt).name
            stage_input(source, renamed)
            source = renamed
        if fmt == "enc":
            output.mkdir()
            archive = staging / "payload.zip"
            args = invoke + ([str(source), str(archive)] if native_sse else ["-o", str(output), str(source)])
        else:
            # UNPEA creates the named directory itself.
            args = invoke + [str(source), str(output), "RESETDATE", "RESETATTR",
                             "EXTRACT2DIR", "INTERACTIVE"]
        if fmt == "pea" and os.name == "nt":
            from pea_desktop import PeaDesktop, PeaInteractionError

            try:
                code = PeaDesktop().run(args, staging, password, stop_event, timeout)
            except PeaInteractionError as exc:
                raise DecryptionError(exc.kind, str(exc)) from None
        else:
            code = _run_decryptor(args, fmt, staging, env, stop_event, timeout)
        if stop_event.is_set():
            raise DecryptionError("cancelled", "用户取消操作")
        if fmt == "pea" and code in (-4, 0xFFFFFFFC):
            raise DecryptionError("cancelled", "用户取消 Pea 解密")
        if fmt == "enc" and code == 3:
            raise DecryptionError("password_wrong", ".enc 密码错误或文件格式无效")
        if native_sse and code == 4:
            raise DecryptionError("unsupported", ".enc 文件头无效，或密钥派生参数超出支持范围")
        if native_sse and code == 7:
            raise DecryptionError("failed", "读取 .enc 或写入解密临时文件失败，请检查访问权限和可用空间")
        if fmt == "enc" and code in (6, 7):
            raise DecryptionError("failed", ".enc 文件完整性校验失败")
        if code != 0:
            raise DecryptionError("failed", f"{DECRYPTION_LABELS[fmt]} 解密未成功（退出码 {code}）")
        if native_sse:
            _extract_sse_zip(archive, output, stop_event)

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
