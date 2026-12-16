# 破壳解压 · MultiExtract

面向 Windows 的**多层嵌套压缩包与加密容器自动解压工具**。支持自动探测文件头、智能切出内嵌压缩数据、多解压引擎自动切换、DPAPI 加密密码记忆、双布局界面与多套主题。

## Windows 4.0.0

[下载正式版](https://github.com/jigongke/MultiExtract/releases/tag/v4.0.0) · [使用与构建说明](native/README.md)

新版采用 C++20 和 Qt 6，提供 Windows x64 单文件版和便携版。展开「输出选项 → ENC 暂存」可以自动管理内存、自定义共享上限或仅使用磁盘。上限针对 ENC 内部 ZIP，后续解压层和最终文件仍需要磁盘空间。

以下内容介绍原有 Python 3.x 版本，4.0 的安装、构建及设置请参考上方说明。

## 核心特性

- **多层自动破壳（最多 5 层）**：自动识别并逐层解压 `ZIP`、`RAR`、`7z` 及其分卷（`.7z.001`、`.zip.001`、`.part01.rar` 等），遇到改后缀或伪装文件时自动识别真实文件头，并支持 MP4 内嵌 ZIP 与深度扫描切包。
- **加密容器支持**：Windows 发布版内置 S.S.E. v3/v4（`.enc`）解密组件，无需安装 Java 或 S.S.E.。支持 PeaZip（`.pea`）后台独立桌面解密，并自动复用密码库候选。
- **多引擎自动调度**：自动检测本机已安装的 **WinRAR / UnRAR**、**7-Zip**、**Bandizip**（含便携版、常见安装目录、注册表与 `PATH`），单引擎失败自动切换备用引擎，取消时可靠清理整个进程树。
- **批量和并行解压**：可多选或拖入多个文件，也可以选择文件夹提交当前目录的压缩包。两个任务同时运行，其余排队。点选任务可查看各自的进度、日志和结果，也可单独取消。每个任务使用自己的输出文件夹。
- **安全与稳健**：
  - 所有压缩包与加密容器先在独立暂存目录解压，发布前全树拦截符号链接、Windows Junction 及路径越界（防 Zip-Slip）。
  - 命令行统一加 `--` 参数终止符防开关/列表文件注入，`.enc` 密码通过子进程环境变量传递不进命令行。
  - Windows 密码库（`password_vault.json`）通过系统 **DPAPI** 加密存储，支持各层数预设存档、单层密码显隐切换与一键清空历史密码。
- **现代双布局与主题系统**：
  - **工作区模式 + 迷你模式**随时无损切换，支持任务历史持久化（SQLite WAL）、状态标识（`✓` / `✕` / `◌`）及右键菜单管理。
  - 内置 **跟随系统**、浅色、深色、护眼绿、暖阳橙、海洋蓝、紫夜及自定义背景图主题，支持 Windows DWM 圆角/深色标题栏与工作区顶部一键深浅切换。
  - 可选「只保留最终解压文件夹」「整理最终输出」「整理时删除顶层 JPG/JPEG」「完成后自动打开结果目录」。

## 下载使用（Windows x64）

前往 [Releases](https://github.com/jigongke/MultiExtract/releases) 页面下载最新的独立单文件版 `MultiExtract-x.y.z-Windows-x64.exe`（无需安装 Python），并可用随附的 `SHA256SUMS.txt` 校验文件完整性。

### 外部运行依赖说明
- **常规压缩包（ZIP / RAR / 7z）**：本机安装 WinRAR、7-Zip 或 Bandizip 任意一种即可（也可将便携版 `exe` 放到程序同目录）。
- **S.S.E. v3/v4（`.enc`）**：Windows 发布版可直接解密 AES、RC6、Serpent、Blowfish、Twofish、GOST28147、Threefish、SHACAL-2 和 Paranoia C4。较旧的格式可试用 [v3.5.15 与 Java](https://github.com/jigongke/MultiExtract/releases/tag/v3.5.15)。格式不受支持时，日志会显示检测到的版本和算法编号。
- **`.pea` 加密文件**：需要安装 PeaZip（`pea.exe`）。

## 从源码运行

直接运行源码时，现有 S.S.E. Java 后端仍可用，需要 Java 11 或以上版本。本仓库的 Windows 构建会编译无 Java 的 v3/v4 后端。

Windows 打包会从 NuGet 获取并校验固定版本的 Bouncy Castle。离线构建时可通过 `MULTIEXTRACT_BOUNCYCASTLE_PACKAGE` 指定已下载的同版本 `.nupkg` 文件。

需要 Python 3.12+（带 Tcl/Tk）。

```powershell
# 可选：安装 Pillow 以启用圆角皮肤与 JPG/WebP 背景图支持
pip install -r requirements.txt

# 启动程序
python multiextract.py
```

### 常用快捷键

| 快捷键 | 功能 |
|---|---|
| `Ctrl+O` | 选择一个或多个压缩包 / 加密文件 |
| `Ctrl+Enter` | 开始解压（在输入框内同样可用） |
| `Esc` | 取消当前选中的解压任务 |
| `Ctrl+,` | 打开设置（主题 / 字体 / 引擎 / 密码库） |
| `F1` | 打开错误码速查与 FAQ |
| `Delete` | 移除选中的历史任务记录 |
| `Ctrl+Q` | 退出程序 |

## 本地数据目录

Windows 下的配置文件与本地数据保存在 `%APPDATA%\MultiExtract`：
- `config.json`：界面主题、字体、引擎偏好与输出整理选项
- `password_vault.json`：Windows DPAPI 加密的密码历史与层数预设
- `task_history.sqlite3`：任务历史记录数据库
- 任务日志保存在当前会话中，最近 50 个完成的任务可在「运行日志」选择「导出日志」，指定位置后保存成文件。旧版本已保存的日志可通过「清理已保存日志」删除。

## 反馈和更新服务

配置服务地址后，程序启动时和运行期间每小时检查更新一次。发现新版本时，用户可打开下载页面。用户通过「问题反馈」主动提交说明，可选择附上错误代码。当前选中任务在本次会话中有日志时，默认附上日志，可以取消勾选。提交后可复制工单查询编号。

- `/tickets` 提供编号查询和公开工单列表。旧版反馈编号也可查询对应工单。
- `/admin/tickets` 用于处理、回复和关闭工单。管理员可在工单详情展开该工单的日志附件。公开列表只展示管理员单独填写并勾选公开的标题、摘要和状态。
- 管理登录使用独立的随机口令。把该口令的 SHA-256 十六进制摘要保存到服务数据目录的 `ticket-admin.sha256`，应用会在登录时读取。

服务默认监听在本机回环地址，经 HTTPS 反向代理对外提供服务。也可用 `serve --listen 0.0.0.0 --port 9443 --cert 完整证书链 --key 私钥` 独立提供 HTTPS。更新公开前可保持空公告。

```bash
python3 service_server.py --data-dir /var/lib/multiextract serve
python3 service_server.py --data-dir /var/lib/multiextract feedback
python3 service_server.py --data-dir /var/lib/multiextract publish 3.5.18 \
  https://github.com/jigongke/MultiExtract/releases/tag/v3.5.18 --notes '版本说明'
```

正式版用 `python build_windows.py --onefile --service-url https://hk1.jegongke.top:9443 --feedback-url https://multiextract-sg-stage.go.altare.global`。前一个地址用于更新，后一个地址用于提交和查询工单。本机测试可通过环境变量 `MULTIEXTRACT_SERVICE_URL` 指向回环服务，也可用 `MULTIEXTRACT_FEEDBACK_URL` 单独覆盖工单地址。

## 打包与测试

安装 PyInstaller 后，构建目录版或独立单文件版（产物输出至 `dist/`）：

```powershell
# 目录版
python build_windows.py

# 单文件版
python build_windows.py --onefile
```

运行语法零警告检查与全部单元测试：

```powershell
python -W error::SyntaxWarning -m py_compile app_icon.py build_windows.py encrypted_archives.py modern_ui.py multiextract.py password_vault.py pea_desktop.py task_history.py window_chrome.py 多层解压工具v3.5.13.py
python -m unittest discover -s tests -v
```

## 第三方组件说明

随仓库附带的 S.S.E. 组件许可信息见 [sse/LICENSE.txt](sse/LICENSE.txt) 与 [sse/THIRD-PARTY-NOTICES.txt](sse/THIRD-PARTY-NOTICES.txt)。
