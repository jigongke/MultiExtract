# 破壳解压 v3.5.13

MultiExtract 可逐层识别和解压 ZIP、RAR、7z 及其分卷，支持工作区和迷你模式。

## 启动与解压

- 在 Windows 上使用带 Tcl/Tk 的 Python 3.12 或更高版本运行 `python multiextract.py`。原脚本名 `多层解压工具v3.5.13.py` 仍可启动程序。
- 常规解压使用 WinRAR、7-Zip 或 Bandizip。可在设置中指定引擎。解压分卷时请选择首卷，例如 `archive.7z.001` 或 `archive.part01.rar`，并把同一套分卷放在同一目录。
- 解密 `.enc` 需要 Java 11 或更高版本及随附的 S.S.E. 组件。解密 `.pea` 需要安装 PeaZip。可填写当前层的密码，程序也会尝试已保存的候选密码。
- Pillow 为可选依赖，提供圆角控件皮肤和 JPG、BMP、WebP 背景图支持。
- 可用 `Ctrl+O` 选择文件，`Ctrl+Enter` 开始解压，`Esc` 取消任务，`Ctrl+,` 打开设置，`F1` 打开帮助。

Windows 下的设置、任务历史和密码库保存在 `%APPDATA%\MultiExtract`。`password_vault.json` 使用 Windows DPAPI 加密保存密码与层数预设。

## 打包与验证

安装 PyInstaller 后，运行 `python build_windows.py` 构建目录版，或运行 `python build_windows.py --onefile` 构建单文件版。产物位于 `dist`。

在项目根目录运行以下检查。

```powershell
python -W error::SyntaxWarning -m py_compile app_icon.py build_windows.py encrypted_archives.py modern_ui.py multiextract.py password_vault.py pea_desktop.py task_history.py window_chrome.py 多层解压工具v3.5.13.py
python -m unittest discover -s tests -v
```
