"""Apply the packaged application icon to Tk windows."""

import os
import tkinter as tk
from pathlib import Path


ICON_DIR = Path(__file__).resolve().parent / 'assets'
WINDOWS_ICON = ICON_DIR / 'app.ico'
FALLBACK_ICON = ICON_DIR / 'app.png'


def apply_window_icon(window):
    if os.name == 'nt':
        try:
            window.iconbitmap(str(WINDOWS_ICON))
            return True
        except tk.TclError:
            pass
    try:
        image = tk.PhotoImage(master=window, file=str(FALLBACK_ICON))
        window.iconphoto(True, image)
        window._dsh_icon_ref = image
        return True
    except tk.TclError:
        return False
