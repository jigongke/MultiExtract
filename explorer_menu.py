import ctypes
import os
import sys


QUICK_EXTRACT_FLAG = '--quick-extract'
_EXTENSIONS = ('.zip', '.rar', '.7z', '.enc', '.pea', '.mp4')
_VERB = r'Software\Classes\SystemFileAssociations\{}\shell\MultiExtract.QuickExtract'


def supports_explorer_menu():
    return os.name == 'nt' and getattr(sys, 'frozen', False)


def set_explorer_menu(executable, enabled):
    import winreg

    # The shell substitutes the selected path into the quoted %1 placeholder.
    command = f'"{executable}" {QUICK_EXTRACT_FLAG} "%1"'
    changed = False

    def write_value(key, name, value):
        nonlocal changed
        try:
            if winreg.QueryValueEx(key, name) == (value, winreg.REG_SZ):
                return
        except FileNotFoundError:
            pass
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        changed = True

    try:
        for extension in _EXTENSIONS:
            verb = _VERB.format(extension)
            if enabled:
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, verb) as key:
                    with winreg.CreateKey(key, 'command') as run:
                        write_value(run, '', command)
                    write_value(key, 'MUIVerb', '用破壳解压快速解压')
                    write_value(key, 'Icon', f'"{executable}",0')
                    write_value(key, 'MultiSelectModel', 'Single')
            else:
                for path in (verb + r'\command', verb):
                    try:
                        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
                        changed = True
                    except FileNotFoundError:
                        pass
    finally:
        if changed:
            ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)
