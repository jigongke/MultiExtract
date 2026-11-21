"""Borderless Tk window controls with Windows taskbar integration."""
import ctypes
from ctypes import wintypes
from tkinter import ttk


GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x80
WS_EX_APPWINDOW = 0x40000


class MonitorInfo(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("monitor", wintypes.RECT),
        ("work", wintypes.RECT),
        ("flags", wintypes.DWORD),
    ]


def install_window_chrome(app, shell, header, title, button):
    root = app.root
    win = ctypes.windll.user32
    win.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
    win.GetAncestor.restype = wintypes.HWND
    win.GetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int)
    win.SetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int, ctypes.c_long)
    win.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
    win.SetWindowPos.argtypes = (wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, wintypes.UINT)
    win.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
    win.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
    win.RedrawWindow.argtypes = (wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT)
    win.MonitorFromWindow.argtypes = (wintypes.HWND, wintypes.DWORD)
    win.MonitorFromWindow.restype = wintypes.HMONITOR
    win.GetMonitorInfoW.argtypes = (wintypes.HMONITOR, ctypes.POINTER(MonitorInfo))
    hwnd = None
    gesture = None
    pending = None
    restore_rect = None

    def register_taskbar():
        nonlocal hwnd
        hwnd = win.GetAncestor(root.winfo_id(), 2)
        if not hwnd:
            return
        style = win.GetWindowLongW(hwnd, GWL_EXSTYLE)
        preferred = (style | WS_EX_APPWINDOW) & ~WS_EX_TOOLWINDOW
        if preferred != style:
            # Windows registers the application window when it is first shown.
            win.ShowWindow(hwnd, 0)
            win.SetWindowLongW(hwnd, GWL_EXSTYLE, preferred)
            win.ShowWindow(hwnd, 4)
        app.set_window_icon(root)

    def move_resize(rect):
        win.SetWindowPos(hwnd, None, rect.left, rect.top, rect.right - rect.left,
                         rect.bottom - rect.top, 0x114)
        win.RedrawWindow(hwnd, None, None, 0x81)

    def maximize(_event=None):
        nonlocal restore_rect
        if not hwnd:
            return "break"
        if restore_rect is not None:
            move_resize(restore_rect)
            restore_rect = None
            maximize_button.configure(text="□")
            return "break"
        monitor = win.MonitorFromWindow(hwnd, 2)
        bounds = MonitorInfo(ctypes.sizeof(MonitorInfo))
        previous = wintypes.RECT()
        if win.GetMonitorInfoW(monitor, ctypes.byref(bounds)) and win.GetWindowRect(hwnd, ctypes.byref(previous)):
            restore_rect = previous
            move_resize(bounds.work)
            maximize_button.configure(text="❐")
        return "break"

    def begin(kind):
        nonlocal gesture
        if not hwnd or restore_rect is not None:
            return "break"
        rect = wintypes.RECT()
        point = wintypes.POINT()
        if win.GetWindowRect(hwnd, ctypes.byref(rect)) and win.GetCursorPos(ctypes.byref(point)):
            gesture = (kind, rect, point, root.minsize())
        return "break"

    def update_gesture():
        nonlocal pending
        pending = None
        if gesture is None:
            return
        kind, rect, start, (min_width, min_height) = gesture
        point = wintypes.POINT()
        if not win.GetCursorPos(ctypes.byref(point)):
            return
        dx, dy = point.x - start.x, point.y - start.y
        if kind == "move":
            win.SetWindowPos(hwnd, None, rect.left + dx, rect.top + dy, 0, 0, 0x15)
        else:
            width = max(min_width, rect.right - rect.left + dx)
            height = max(min_height, rect.bottom - rect.top + dy)
            win.SetWindowPos(hwnd, None, 0, 0, width, height, 0x116)
            win.RedrawWindow(hwnd, None, None, 0x81)

    def motion(_event):
        nonlocal pending
        if gesture is not None and pending is None:
            pending = shell.after(8, update_gesture)
        return "break"

    def end(_event):
        nonlocal gesture, pending
        if pending is not None:
            shell.after_cancel(pending)
            pending = None
        if gesture is not None:
            update_gesture()
            gesture = None
        return "break"

    def minimize():
        if hwnd:
            win.ShowWindow(hwnd, 6)

    button(header, "×", app._on_close, "WorkspaceCaption.TButton").pack(side="right", padx=(4, 0))
    maximize_button = button(header, "□", maximize, "WorkspaceCaption.TButton")
    maximize_button.pack(side="right", padx=(4, 0))
    button(header, "−", minimize, "WorkspaceCaption.TButton").pack(side="right")
    # A single gesture handler owns the resize. ttk.Sizegrip also installs
    # drag callbacks at the class level, competing with a custom handler.
    grip = ttk.Label(shell, text="◢", cursor="size_nw_se", foreground="#8492a7")
    grip.place(relx=1, rely=1, anchor="se")
    grip.bind("<ButtonPress-1>", lambda _event: begin("resize"))
    grip.bind("<B1-Motion>", motion)
    grip.bind("<ButtonRelease-1>", end)
    for widget in (header, title):
        widget.bind("<ButtonPress-1>", lambda _event: begin("move"))
        widget.bind("<B1-Motion>", motion)
        widget.bind("<ButtonRelease-1>", end)
        widget.bind("<Double-Button-1>", maximize)
    root.overrideredirect(True)
    shell.after_idle(register_taskbar)
    shell.after_idle(grip.lift)
