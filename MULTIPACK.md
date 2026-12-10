# 套壳压缩 · MultiPack

独立的 Windows x64 多层打包工具。按从内到外的顺序设置 1–5 层，每层独立设置密码。默认顺序是 7z、ZIP 伪装为 MP4、ZIP 伪装为 MP4、S.S.E. v4 AES-256 ENC。破壳解压按相反顺序解包。

1. 选择一个或多个文件，或选择一个文件夹。
2. 为各层选择格式并填写密码。ENC 层必须填写密码，其他各层可留空。ZIP 密码使用半角可打印字符。
3. 每个 ZIP 伪装为 MP4 层都要选择一段本地 MP4 视频。结果保留视频，并在尾部附上该层 ZIP。
4. 选定保存位置后开始打包。源文件保留原名，各层沿用你填写的输出主名。默认四层下，输入 `111` 并将输出命名为 `567`，会依次生成 `567.7z`、`567.mp4`、`567.mp4` 和最终的 `567.mp4.enc`。

## 从源码打包

在本分支安装 PyInstaller，准备 x64 版 7-Zip 后运行 `python build_multipack.py`。可用 `--7zip-dir` 指定构建所用的 7-Zip 安装目录，并用 `MULTIEXTRACT_BOUNCYCASTLE_PACKAGE` 指定构建所用的 NuGet 缓存。

Windows 单文件版包含 7-Zip 的可执行文件和库，用于创建 7z 和 ZIP。7-Zip 的源代码、下载和许可信息见 [7-Zip 官网](https://www.7-zip.org/)。7-Zip 的大部分代码采用 GNU LGPL，原始许可文件随程序打包。ENC 组件基于 Bouncy Castle，其许可文件也随程序打包。
