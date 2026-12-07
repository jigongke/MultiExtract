"""Run the Windows PEA backend on a separate desktop for unattended extraction."""

import ctypes as c
from ctypes import wintypes as w
import subprocess
from time import monotonic
from uuid import uuid4


class PeaInteractionError(Exception):
    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind


class StartupInfo(c.Structure):
    _fields_ = [
        ("size", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
        *[(name, w.DWORD) for name in ("x", "y", "width", "height", "columns", "rows", "fill", "flags")],
        ("show", w.WORD), ("reserved_size", w.WORD), ("reserved_bytes", w.LPBYTE),
        ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE),
    ]


class ProcessInfo(c.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


WNDENUMPROC = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
DESKTOP_ACCESS = 0x000F01FF
CREATE_NO_WINDOW = 0x08000000
WAIT_TIMEOUT = 0x102
WAIT_OBJECT_0 = 0
GWL_STYLE = -16
ES_PASSWORD = 0x20
WM_SETTEXT = 0x000C
WM_GETTEXT = 0x000D
SMTO_ABORTIFHUNG = 0x0002
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202


def _api(dll, name, result, *arguments):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = arguments
    return fn


class PeaDesktop:
    def __init__(self):
        user = c.WinDLL("user32", use_last_error=True)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        self.create_desktop = _api(user, "CreateDesktopW", w.HANDLE, w.LPCWSTR, w.LPCWSTR,
                                   w.LPVOID, w.DWORD, w.DWORD, w.LPVOID)
        self.close_desktop = _api(user, "CloseDesktop", w.BOOL, w.HANDLE)
        self.open_process = _api(kernel, "CreateProcessW", w.BOOL, w.LPCWSTR, w.LPWSTR,
                                 w.LPVOID, w.LPVOID, w.BOOL, w.DWORD, w.LPVOID, w.LPCWSTR,
                                 c.POINTER(StartupInfo), c.POINTER(ProcessInfo))
        self.close_handle = _api(kernel, "CloseHandle", w.BOOL, w.HANDLE)
        self.wait_process = _api(kernel, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.stop_process = _api(kernel, "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
        self.exit_code = _api(kernel, "GetExitCodeProcess", w.BOOL, w.HANDLE, c.POINTER(w.DWORD))
        self.enum_windows = _api(user, "EnumDesktopWindows", w.BOOL, w.HANDLE, WNDENUMPROC, w.LPARAM)
        self.enum_controls = _api(user, "EnumChildWindows", w.BOOL, w.HWND, WNDENUMPROC, w.LPARAM)
        self.window_pid = _api(user, "GetWindowThreadProcessId", w.DWORD, w.HWND, c.POINTER(w.DWORD))
        self.window_class = _api(user, "GetClassNameW", c.c_int, w.HWND, w.LPWSTR, c.c_int)
        self.visible = _api(user, "IsWindowVisible", w.BOOL, w.HWND)
        self.enabled = _api(user, "IsWindowEnabled", w.BOOL, w.HWND)
        self.parent = _api(user, "GetParent", w.HWND, w.HWND)
        self.style = _api(user, "GetWindowLongW", w.LONG, w.HWND, c.c_int)
        self.rect = _api(user, "GetWindowRect", w.BOOL, w.HWND, c.POINTER(w.RECT))
        self.send = _api(user, "SendMessageTimeoutW", w.LPARAM, w.HWND, w.UINT, w.WPARAM, w.LPARAM,
                         w.UINT, w.UINT, c.POINTER(c.c_size_t))
        self.post = _api(user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    def _windows(self, enumerate_windows, parent):
        handles = []

        @WNDENUMPROC
        def collect(hwnd, _):
            if self.visible(hwnd):
                handles.append(hwnd)
            return True

        enumerate_windows(parent, collect, 0)
        return handles

    def _class(self, hwnd):
        name = c.create_unicode_buffer(64)
        self.window_class(hwnd, name, len(name))
        return name.value

    def _bounds(self, hwnd):
        bounds = w.RECT()
        self.rect(hwnd, c.byref(bounds))
        return bounds

    def _dialog_error(self, hwnd):
        for control in self._windows(self.enum_controls, hwnd):
            if self._class(control) != "Static":
                continue
            label = c.create_unicode_buffer(512)
            result = c.c_size_t()
            if self.send(control, WM_GETTEXT, len(label), c.addressof(label), SMTO_ABORTIFHUNG, 100,
                         c.byref(result)):
                text = label.value.casefold()
                if any(message in text for message in ("wrong password", "invalid password length", "密码错误")):
                    return PeaInteractionError("password_wrong", "Pea 未接受当前层的密码或需要密钥文件。")
        return PeaInteractionError("failed", "Pea 无法解压。请核对本层密码、密钥文件、分卷及文件完整性。")

    def _prompt(self, desktop, pid):
        unsupported = None
        for hwnd in self._windows(self.enum_windows, desktop):
            owner = w.DWORD()
            self.window_pid(hwnd, c.byref(owner))
            if owner.value != pid:
                continue
            if self._class(hwnd) == "#32770":
                raise self._dialog_error(hwnd)
            controls = self._windows(self.enum_controls, hwnd)
            for edit in controls:
                # Pea uses a native Windows password Edit control.
                if self._class(edit) == "Edit" and self.style(edit, GWL_STYLE) & ES_PASSWORD:
                    unsupported = (edit, None)
                    parent = self.parent(edit)
                    edit_bottom = self._bounds(edit).bottom
                    buttons = [button for button in controls if self.parent(button) == parent
                               and self._class(button) == "Button" and self.enabled(button)]
                    # The Lazarus Win32 password page puts OK then Cancel below the edit.
                    lower = [button for button in buttons
                             if self._bounds(button).top >= edit_bottom]
                    if len(lower) == 2:
                        return edit, min(lower, key=lambda button: self._bounds(button).left)
        return unsupported

    def _submit(self, prompt, password):
        field, ok = prompt
        secret = c.create_unicode_buffer(password)
        try:
            result = c.c_size_t()
            received = self.send(field, WM_SETTEXT, 0, c.addressof(secret), SMTO_ABORTIFHUNG, 1000,
                                 c.byref(result))
            if not received or not result.value:
                raise PeaInteractionError("failed", "无法将当前层密码传给 Pea。")
        finally:
            c.memset(c.addressof(secret), 0, c.sizeof(secret))
        # Lazarus bitmap buttons handle mouse events directly.
        inside_button = (5 << 16) | 5
        if not self.post(ok, WM_LBUTTONDOWN, 1, inside_button) or not self.post(ok, WM_LBUTTONUP, 0, inside_button):
            raise PeaInteractionError("failed", "无法确认 Pea 的密码请求。")

    def run(self, args, cwd, password, stop_event, timeout):
        if stop_event.is_set():
            raise PeaInteractionError("cancelled", "用户取消操作")
        name = f"MultiExtract-Pea-{uuid4().hex}"
        # Only this Pea process is associated with the desktop. It is never switched into view.
        desktop = self.create_desktop(name, None, None, 0, DESKTOP_ACCESS, None)
        if not desktop:
            raise PeaInteractionError("start", "无法为 Pea 创建后台桌面。")
        info = ProcessInfo()
        try:
            startup = StartupInfo(size=c.sizeof(StartupInfo), desktop=name)
            command = c.create_unicode_buffer(subprocess.list2cmdline(args))
            if not self.open_process(args[0], command, None, None, False, CREATE_NO_WINDOW, None, str(cwd),
                                     c.byref(startup), c.byref(info)):
                raise PeaInteractionError("start", f"无法启动 Pea（系统错误 {c.get_last_error()}）")
            self.close_handle(info.thread)
            deadline = monotonic() + timeout
            submitted = False
            prompt_since = None
            while True:
                status = self.wait_process(info.process, 100)
                if status == WAIT_OBJECT_0:
                    break
                if status != WAIT_TIMEOUT:
                    raise PeaInteractionError("failed", "无法等待 Pea 解压进程。")
                if stop_event.is_set():
                    raise PeaInteractionError("cancelled", "用户取消操作")
                if monotonic() >= deadline:
                    raise PeaInteractionError("timeout", "Pea 解压超时。")
                prompt = self._prompt(desktop, info.pid)
                if not prompt:
                    prompt_since = None
                    continue
                if not password:
                    raise PeaInteractionError("password_required", "请在破壳解压中填写这一层的 .pea 密码。")
                now = monotonic()
                if prompt_since is None:
                    prompt_since = now
                if not submitted and prompt[1]:
                    self._submit(prompt, password)
                    submitted = True
                elif now - prompt_since >= 8:
                    raise PeaInteractionError("failed", "Pea 未接受后台输入。请检查当前系统安装的 PeaZip 版本。")
            code = w.DWORD()
            if not self.exit_code(info.process, c.byref(code)):
                raise PeaInteractionError("failed", "无法读取 Pea 解压结果。")
            return code.value
        finally:
            if info.process:
                if self.wait_process(info.process, 0) == WAIT_TIMEOUT:
                    self.stop_process(info.process, 1)
                    self.wait_process(info.process, 5000)
                self.close_handle(info.process)
            self.close_desktop(desktop)

