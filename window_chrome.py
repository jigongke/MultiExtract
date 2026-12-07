"""Borderless Tk window controls with Windows taskbar integration."""
import ctypes
from ctypes import wintypes
from tkinter import ttk


GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x80
WS_EX_APPWINDOW = 0x40000
WM_NCLBUTTONDOWN = 0x00A1
HTCAPTION = 2
SW_SHOW = 5


class MonitorInfo(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("monitor", wintypes.RECT),
        ("work", wintypes.RECT),
        ("flags", wintypes.DWORD),
    ]


def apply_dwm_chrome(win, *, dark=False, border_color=None, rounded=True):
    """Apply supported DWM attributes to Tk's outer window."""
    try:
        get_ancestor = ctypes.windll.user32.GetAncestor
        get_ancestor.argtypes = (wintypes.HWND, wintypes.UINT)
        get_ancestor.restype = wintypes.HWND
        hwnd = get_ancestor(win.winfo_id(), 2)
        if not hwnd:
            return
        set_attribute = ctypes.windll.dwmapi.DwmSetWindowAttribute
        set_attribute.argtypes = (wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
        set_attribute.restype = ctypes.c_long
    except Exception:
        return

    def apply(attribute, value):
        try:
            return set_attribute(hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value)) == 0
        except Exception:
            return False

    if not apply(20, wintypes.BOOL(dark)):
        apply(19, wintypes.BOOL(dark))
    if rounded:
        apply(33, wintypes.DWORD(2))
    if isinstance(border_color, str) and border_color.startswith("#") and len(border_color) == 7:
        try:
            rgb = bytes.fromhex(border_color[1:])
        except ValueError:
            return
        if len(rgb) == 3:
            apply(34, wintypes.DWORD(int.from_bytes(rgb, "little")))


def install_window_chrome(app, shell, header, title, button):
    root = app.root
    win = ctypes.windll.user32
    win.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
    win.GetAncestor.restype = wintypes.HWND
    win.GetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int)
    win.SetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int, ctypes.c_long)
    win.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
    win.ReleaseCapture.argtypes = ()
    win.ReleaseCapture.restype = wintypes.BOOL
    win.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    win.PostMessageW.restype = wintypes.BOOL
    win.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
    win.MonitorFromWindow.argtypes = (wintypes.HWND, wintypes.DWORD)
    win.MonitorFromWindow.restype = wintypes.HMONITOR
    win.GetMonitorInfoW.argtypes = (wintypes.HMONITOR, ctypes.POINTER(MonitorInfo))
    hwnd = None
    gesture = None
    pointer = None
    pending = None
    restore_rect = None
    caption_press = None
    drag_threshold = max(3, round(root.winfo_fpixels("2p")))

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
            win.ShowWindow(hwnd, SW_SHOW)
        app._apply_window_chrome(root, app.appearance.palette())
        app.set_window_icon(root)

    def move_resize(rect):
        width = rect.right - rect.left
        height = rect.bottom - rect.top
        # Let Tk lay out its children as it resizes the Windows wrapper.
        root.geometry(f"{width}x{height}+{rect.left}+{rect.top}")
        root.update_idletasks()

    def maximize(_event=None):
        nonlocal restore_rect, caption_press
        caption_press = None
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

    def prepare_move(event):
        nonlocal caption_press
        if hwnd and restore_rect is None:
            caption_press = (event.x_root, event.y_root)
        return "break"

    def drag_caption(event):
        nonlocal caption_press
        if caption_press is None:
            return "break"
        x, y = event.x_root, event.y_root
        start_x, start_y = caption_press
        if max(abs(x - start_x), abs(y - start_y)) < drag_threshold:
            return "break"
        caption_press = None
        # Let Windows move the existing window surface in its native drag loop.
        # Tk keeps layout ownership for edge and corner sizing.
        # Queue the message so the native move loop starts outside the Tk callback.
        win.ReleaseCapture()
        screen_point = (x & 0xFFFF) | ((y & 0xFFFF) << 16)
        win.PostMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, screen_point)
        return "break"

    def end_caption(_event):
        nonlocal caption_press
        caption_press = None
        return "break"

    def begin(event, edge):
        nonlocal gesture, pointer
        if not hwnd or restore_rect is not None:
            return "break"
        rect = wintypes.RECT()
        if win.GetWindowRect(hwnd, ctypes.byref(rect)):
            pointer = (event.x_root, event.y_root)
            gesture = (edge, rect, pointer, root.minsize())
        return "break"

    def update_gesture():
        nonlocal pending
        pending = None
        if gesture is None:
            return
        edge, origin, start, (min_width, min_height) = gesture
        rect = wintypes.RECT(origin.left, origin.top, origin.right, origin.bottom)
        dx, dy = pointer[0] - start[0], pointer[1] - start[1]
        if "w" in edge:
            rect.left = min(rect.left + dx, rect.right - min_width)
        elif "e" in edge:
            rect.right = max(rect.right + dx, rect.left + min_width)
        if "n" in edge:
            rect.top = min(rect.top + dy, rect.bottom - min_height)
        elif "s" in edge:
            rect.bottom = max(rect.bottom + dy, rect.top + min_height)
        move_resize(rect)

    def motion(event):
        nonlocal pending, pointer
        if gesture is not None:
            pointer = (event.x_root, event.y_root)
            if pending is None:
                pending = shell.after(16, update_gesture)
        return "break"

    def end(event):
        nonlocal gesture, pending, pointer
        if pending is not None:
            shell.after_cancel(pending)
            pending = None
        if gesture is not None:
            pointer = (event.x_root, event.y_root)
            update_gesture()
            gesture = None
        return "break"

    def minimize():
        if hwnd:
            win.ShowWindow(hwnd, 6)

    button(header, "×", app._on_close, "WorkspaceCaptionClose.TButton").pack(side="right", padx=(4, 0))
    maximize_button = button(header, "□", maximize, "WorkspaceCaption.TButton")
    maximize_button.pack(side="right", padx=(4, 0))
    button(header, "−", minimize, "WorkspaceCaption.TButton").pack(side="right")
    thickness = max(5, round(root.winfo_fpixels("4p")))
    inset = 2 * thickness
    placements = {
        "n": ("sb_v_double_arrow", dict(x=inset, relwidth=1, width=-2 * inset, height=thickness)),
        "s": ("sb_v_double_arrow", dict(x=inset, rely=1, anchor="sw",
                                       relwidth=1, width=-2 * inset, height=thickness)),
        "w": ("sb_h_double_arrow", dict(y=inset, relheight=1, height=-2 * inset, width=thickness)),
        "e": ("sb_h_double_arrow", dict(y=inset, relx=1, anchor="ne",
                                       relheight=1, height=-2 * inset, width=thickness)),
        "nw": ("size_nw_se", dict(width=inset, height=inset)),
        "ne": ("size_ne_sw", dict(relx=1, anchor="ne", width=inset, height=inset)),
        "sw": ("size_ne_sw", dict(rely=1, anchor="sw", width=inset, height=inset)),
        "se": ("size_nw_se", dict(relx=1, rely=1, anchor="se", width=inset, height=inset)),
    }
    grips = []
    for edge, (cursor, placement) in placements.items():
        grip = ttk.Frame(root, name=f"resize_{edge}", cursor=cursor)
        grip.place(**placement)
        grip.bind("<ButtonPress-1>", lambda event, direction=edge: begin(event, direction))
        grip.bind("<B1-Motion>", motion)
        grip.bind("<ButtonRelease-1>", end)
        grips.append(grip)

    def lift_grips():
        for grip in grips:
            grip.lift()

    def initialize():
        nonlocal setup_job
        setup_job = None
        register_taskbar()
        lift_grips()

    def remove_grips(event):
        if event.widget is shell:
            if setup_job is not None:
                shell.after_cancel(setup_job)
            if pending is not None:
                shell.after_cancel(pending)
            for grip in grips:
                if grip.winfo_exists():
                    grip.destroy()

    shell.bind("<Destroy>", remove_grips, add="+")
    for widget in (header, title):
        widget.bind("<ButtonPress-1>", prepare_move)
        widget.bind("<B1-Motion>", drag_caption)
        widget.bind("<ButtonRelease-1>", end_caption)
        widget.bind("<Double-Button-1>", maximize)
    root.overrideredirect(True)
    setup_job = shell.after_idle(initialize)
