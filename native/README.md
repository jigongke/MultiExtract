# 破壳解压 4.0 · Windows x64 正式版

独立运行 MultiExtract-4.0.1-x64.exe，或者解压整个便携包并启动 MultiExtract.exe。单文件版每次启动在当前用户 LocalAppData 下展开独立运行目录，窗口退出后清理。强制终止可能留下运行文件。频繁使用或批量右键时建议用便携包。

应用界面、任务队列、引擎适配、分层处理、校验、配置和网络客户端用 C++20 与 Qt Widgets 实现。S.S.E. 继续调用仓库的 C# 和 Bouncy Castle 解密组件。无需安装 Python 或 Java。普通压缩包需要已有的 7-Zip、Bandizip 或 WinRAR，PEA 需要 PeaZip。请只在受信任的目录运行，手动引擎仅选择可信程序。外部引擎的密码参数可能被同机进程看到。

## 开始使用

- 拖入文件、分卷首卷或文件夹。文件夹只扫描第一层。点击取消选择可撤回本次选择，记录可右键移除。每次启动任务固定使用当时的配置，最多两个任务同时运行。
- 层数为上限。点击层数载入存档，修改后点保存当前档。密码保存在当前 Windows 用户的 DPAPI 密码库。展开输出选项可以调整临时目录、最终目录、保留中间层、按任务分组、顶层 JPG 清理、完成校验和自动打开。SHA-256 比较的是整理输出前后的字节，无法代替来源校验。
- 本地数据目录为 %APPDATA%\MultiExtractNative。首次启动从 %APPDATA%\MultiExtract 读取当前格式的设置、历史和加密密码库，之后独立保存。4.0 版右键菜单单独注册，默认关闭。移除程序前可先取消勾选。不会改动旧版菜单。
- 运行日志只保存在内存中，可主动导出。提交工单前请检查日志中是否有不想分享的文件名和路径。未提交时不会上传日志。4.0 版查询原有正式版更新公告，不自动替换程序。
- Ctrl+O 添加，Ctrl+Enter 解压，Esc 取消，Ctrl+, 设置，F1 帮助，Delete 移除选中记录，Ctrl+Q 退出。

## 构建及验收

在 Windows x64 使用 Qt 6.8.3 MinGW 13.1.0 组件 qtbase 和 qtimageformats、Git for Windows 的 libzstd、Python 3.14 构建脚本及旧版的 SSE 编译依赖。Qt 目录包含 bin、include、lib、plugins 及 Tools/mingw1310_64。可设置 MULTIEXTRACT_BOUNCYCASTLE_PACKAGE 指定本地 NuGet 包。执行 build.ps1 -Qt 对应目录，然后 package.ps1 -Qt 对应目录。运行期不调用 Python。测试程序和普通发行包分开编译。tests.ps1 在独立临时目录进行测试。实测真实 ENC 时通过 ME_SAMPLE 环境变量指定以竖线分隔的测试密码。

主要文件包括 main.cpp（单实例转发）、window.hpp 和 canvas.hpp（窗口）、store.hpp（SQLite 与设置）、core.hpp（DPAPI、元数据、引擎探测）、engines.hpp（进程与取消）、pipeline.hpp（任务与整理）、zip.hpp（已验证 ENC 提取）、portable.cpp（单文件启动器）。旧版服务端和 MultiPack 继续使用原代码。


## 内存暂存

在工作区展开「输出选项 → ENC 暂存」。自动模式使用物理内存的 1/3 作为共享上限，也可选择「自定义上限」输入 GiB 或「仅磁盘」。只限制 ENC 内部 ZIP 暂存，按源文件大小估算，不限制整个进程内存。新设置对后续分配生效，启动时保留至少 4 GiB 可用物理内存、3 GiB 提交余量。分配失败或余额不足时使用磁盘。Windows 可将共享内存分页到磁盘。已开始的任务不会动态迁移，后续外部解压层和最终文件仍需磁盘空间。可在启动进程前设置环境变量 ME_DISK_ONLY=1 强制使用磁盘。日志中“ENC · 内存暂存”或“ENC · 磁盘暂存”表示实际尝试的路径。仅在完整性认证通过并且解密进程成功退出后读取 ZIP。升级前先关闭其他 4.0 窗口。

## 性能加速

本版产物默认输出到 outputs/v4.0.1。单文件启动时最多使用三个线程并行展开依赖。前台只刷新有变化的进度和新增日志，最小化时跳过进度绘制。窗口还原后自动同步最新状态。

S.S.E. v4 的 BLAKE3 校验、大文件 Blowfish CTR 运算由随附的 MultiExtractSse.dll 执行，保留密码派生、完整性认证与失败清理。请保持便携版目录完整。构建使用随源码提供的 vendor 目录，无需执行 vendor.py。该脚本仅用于从固定版本、固定哈希的上游源码重新产生依赖。
历史记录按时间分批加载。自定义背景在后台解码，按当前窗口尺寸缓存可见区域，切换主题或改变尺寸后重新生成。
