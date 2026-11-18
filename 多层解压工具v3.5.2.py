#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多层解压工具 v3.4（多引擎 · 主题 · 字体 · 自定义背景）
===============================================
v3.4 = v3.3 + 输出整理 + 取消/进度加固 + 网络盘打包

v3.4 新增：
  ✨ 只保留最终解压文件夹：完成后自动删除中间层（_解压1、_解压2 …）
  ✨ 整理最终输出：把最终目录里的文件夹提到上一层，并删除 jpg 与空目录
  ✨ 最终输出位置可自选（主窗口「最终输出到」）
  ✨ 全自动记忆：主题 / 字体 / 背景图 / 层数 / 引擎路径 / 清理选项
  🔧 两条进度条全引擎兼容（回车刷新、退格刷新、无换行输出都能解析）
  🔧 主进度条与层内进度联动，任何引擎下都会持续前进
  🔧 取消全面加固：立即反馈、按 PID 结束进程树、各阶段都响应取消
  🔧 解压完成判定改为实时监测硬判定，未完成绝不进入下一层
  🔧 网络盘打包：工作目录与产物留在本机磁盘，构建后自动回拷
  🔧 启动崩溃兜底：写 crash.log 并弹窗，不再"一闪而过"无任何提示

v3.3（历史）：
  ✨ 主题模式 / 自定义背景图 / 字体设置 / 设置窗口实时预览
  ✨ 多引擎兼容：WinRAR、7-Zip、Bandizip 自动检测、手动指定、失败自动切换
  ✨ 全新软件图标：16/24/32/48/64/128/256 全尺寸，窗口与 exe 同步
  🔧 命令行引擎统一加 stdin=DEVNULL，避免加密包无密码时挂起等待输入

v3.2（历史）：
  🔧 修复 sniff_header / WinRAR 取消残留 / 唯一名死循环 / 完成判定误判
  ✨ 实时解压进度监控（大小 / 速度 / 剩余时间）+ 文件级进度条
===============================================
"""

import sys, os, time, json, math, codecs, zipfile, base64, shutil, subprocess, queue, threading, traceback, logging, re, tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Tuple, Set, Callable

if os.name == 'nt':
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

import tkinter as tk
# 内嵌图标（由 tools/make_icon.py 生成）；缺失时程序照常运行
try:
    import app_icon as app_icon_mod
except Exception:
    app_icon_mod = None

from tkinter import ttk, filedialog, messagebox

# ============================================================
#  常量
# ============================================================
APP_VERSION = "3.5.2"
APP_TITLE = f"多层解压工具 v{APP_VERSION}"
LAYER_MAX = 5          # 连续解压最大层数（下拉可选）
LAYER_CHOICES = tuple(str(i) for i in range(1, LAYER_MAX + 1))
ARCHIVE_EXTS = ('.zip', '.rar', '.7z')
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

# ============================================================
#  一、错误码体系（来自 v2.9）
# ============================================================
class ErrorCode:
    """统一错误码"""
    ENGINE_NOT_FOUND      = 'ERR_ENGINE_NOT_FOUND'
    ENGINE_INVALID        = 'ERR_ENGINE_INVALID'
    EXTRACT_TIMEOUT       = 'ERR_EXTRACT_TIMEOUT'
    EXTRACT_FAILED        = 'ERR_EXTRACT_FAILED'
    EXTRACT_NO_OUTPUT     = 'ERR_EXTRACT_NO_OUTPUT'
    PASSWORD_WRONG        = 'ERR_PASSWORD_WRONG'
    PASSWORD_ENCRYPTED    = 'ERR_PASSWORD_ENCRYPTED'
    FILE_NOT_FOUND        = 'ERR_FILE_NOT_FOUND'
    FILE_FORMAT_UNKNOWN   = 'ERR_FILE_FORMAT_UNKNOWN'
    FILE_LOCKED           = 'ERR_FILE_LOCKED'
    PERMISSION_DENIED     = 'ERR_PERMISSION_DENIED'
    MEMORY                = 'ERR_MEMORY'
    PROCESS_START_FAILED  = 'ERR_PROCESS_START_FAILED'
    CANCELLED             = 'ERR_CANCELLED'

    ZH = {
        ENGINE_NOT_FOUND:     '未找到解压引擎，请先选择 WinRAR.exe',
        ENGINE_INVALID:       '解压引擎无效（需 WinRAR.exe / Rar.exe / UnRAR.exe）',
        EXTRACT_TIMEOUT:      '解压超时',
        EXTRACT_FAILED:       '解压失败',
        EXTRACT_NO_OUTPUT:    '解压未产出文件（可能密码错误或文件损坏）',
        PASSWORD_WRONG:       '密码错误',
        PASSWORD_ENCRYPTED:   '该压缩包已加密但未提供正确密码',
        FILE_NOT_FOUND:       '文件不存在',
        FILE_FORMAT_UNKNOWN:  '不是受支持的压缩格式',
        FILE_LOCKED:          '文件被占用（可能被其他程序打开）',
        PERMISSION_DENIED:    '权限不足',
        MEMORY:               '内存不足或数据异常',
        PROCESS_START_FAILED: '无法启动解压程序',
        CANCELLED:            '用户取消操作',
    }

class AppError(Exception):
    """携带错误码的业务异常"""
    def __init__(self, code, detail=''):
        self.code = code
        self.zh = ErrorCode.ZH.get(code, code)
        super().__init__(f"[{code}] {self.zh}" + (f" - {detail}" if detail else ''))
    def __str__(self):
        return super().__str__()


# ============================================================
#  二、文件识别工具
# ============================================================
SIGS = [
    (b'PK\x03\x04', 'zip'),
    (b'PK\x05\x06', 'zip'),
    (b'PK\x07\x08', 'zip'),
    (b'Rar!\x1a\x07\x00', 'rar'),
    (b'Rar!\x1a\x07\x01\x00', 'rar'),
    (b'7z\xbc\xaf\x27\x1c', '7z'),
]

# 密码错误关键词
PASSWORD_ERROR_KEYWORDS = [
    'wrong password', 'incorrect password', 'bad password',
    'password错误', '密码错误', '密码不对', 'wrong archive password',
    'archive is encrypted', 'file is encrypted',
]


def sniff_header(fp):
    """探测文件头，静默返回 None（不阻断流程）"""
    try:
        with open(fp, 'rb') as f:
            h = f.read(4096)
        for sig, fmt in SIGS:
            if h.startswith(sig):
                return fmt
    except Exception:
        pass
    return None


def header_hex(fp, n=16):
    try:
        with open(fp, 'rb') as f:
            return f.read(n).hex(' ')
    except Exception:
        return '?'


def deep_scan(fp, max_scan_mb=1024, cancel_event=None):
    """深度扫描，支持取消（默认上限 1GB）

    改动(FIX-C1)：原实现 window = tail + data 后用 off = base + idx，
    但 window[0] 实际对应文件偏移 base - len(tail)，导致第二块起
    所有命中偏移统一偏大 len(tail)（32 字节）。split_file 会从错误位置
    切片，产出的包头部残缺 → 解压必失败且报"密码错/文件损坏"（误导）。
    四方联合审查（mimo/gemini/glm/kimi）独立确认此 bug 并给出一致修复。
    """
    found = []
    sigs_sorted = sorted(((len(s), s, f) for s, f in SIGS), key=lambda x: -x[0])
    try:
        size = os.path.getsize(fp)
        cap = min(size, max_scan_mb * 1024 * 1024)
        with open(fp, 'rb') as f:
            base = 0
            tail = b''
            while base < cap:
                if cancel_event and cancel_event.is_set():
                    return []
                data = f.read(4 * 1024 * 1024)
                if not data:
                    break
                window = tail + data
                window_start = base - len(tail)   # window[0] 的真实绝对偏移
                for _, sig, fmt in sigs_sorted:
                    idx = window.find(sig)
                    while idx >= 0:
                        off = window_start + idx
                        if off >= 0:
                            found.append((fmt, off))
                        idx = window.find(sig, idx + 1)
                base += len(data)
                tail = data[-32:]
    except Exception:
        pass
    uniq = {}
    for fmt, off in found:
        uniq.setdefault(off, fmt)
    return sorted(((f, o) for o, f in uniq.items()), key=lambda x: x[1])[:20]


def split_file(src, dst, offset, cancel_event=None):
    """从 src 的 offset 处切出数据写到 dst。

    改动(FIX-C4b)：原实现无取消检查 —— 切 1GB 文件要循环 256 次，
    期间用户点取消毫无反应。现在每个 4MB 块检查一次 cancel_event，
    取消时删除半成品并抛 CANCELLED。
    """
    try:
        with open(src, 'rb') as fin, open(dst, 'wb') as fout:
            fin.seek(offset)
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    fout.close()
                    try:
                        os.remove(dst)          # 删掉半成品
                    except OSError:
                        pass
                    raise AppError(ErrorCode.CANCELLED)
                b = fin.read(4 * 1024 * 1024)
                if not b:
                    break
                fout.write(b)
    except AppError:
        raise
    except PermissionError:
        raise AppError(ErrorCode.PERMISSION_DENIED, dst)
    except OSError as e:
        if e.errno in (13,):
            raise AppError(ErrorCode.FILE_LOCKED, dst)
        raise


def only_change_ext(filepath, new_ext):
    filepath = os.path.abspath(filepath)
    p = Path(filepath)
    new_ext = new_ext.lstrip('.')
    folder = p.parent
    stem = p.stem
    target = folder / f"{stem}.{new_ext}"
    if str(target) != str(p):
        if not target.exists():
            try:
                os.rename(p, target)
            except PermissionError:
                raise AppError(ErrorCode.PERMISSION_DENIED, str(target))
            return str(target)
        for i in range(1, 1001):
            cand = folder / f"{stem}({i}).{new_ext}"
            if not cand.exists():
                try:
                    os.rename(p, cand)
                except PermissionError:
                    raise AppError(ErrorCode.PERMISSION_DENIED, str(cand))
                return str(cand)
    return str(p)


def unique_filepath(folder, stem, ext):
    ext = ext.lstrip('.')
    cand = Path(folder) / f"{stem}.{ext}"
    if not cand.exists():
        return str(cand)
    for i in range(1, 1001):
        cand = Path(folder) / f"{stem}({i}).{ext}"
        if not cand.exists():
            return str(cand)
    raise RuntimeError('无法生成唯一文件名，已尝试 1000 次')


def unique_dirpath(parent, name):
    cand = Path(parent) / name
    if not cand.exists():
        return str(cand)
    for i in range(1, 1001):
        cand = Path(parent) / f"{name}({i})"
        if not cand.exists():
            return str(cand)
    raise RuntimeError('无法生成唯一目录名，已尝试 1000 次')


def open_folder(path):
    try:
        if os.name == 'nt':
            os.startfile(path)
        else:
            subprocess.Popen(['xdg-open', path])
    except Exception:
        pass


def get_dir_size(path):
    """计算目录下所有文件的总大小（字节）

    进度条每秒采样一次，用 os.scandir 迭代比 Path.rglob 快很多，
    解压出几万个文件时也不会拖慢界面与解压速度。
    """
    total = 0
    stack = [str(path)]
    try:
        while stack:
            current = stack.pop()
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
    except Exception:
        pass
    return total


def get_file_size_str(size_bytes):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


def format_speed(bytes_per_sec):
    """格式化速度"""
    if bytes_per_sec < 1024:
        return f"{bytes_per_sec:.0f} B/s"
    elif bytes_per_sec < 1024 * 1024:
        return f"{bytes_per_sec / 1024:.1f} KB/s"
    elif bytes_per_sec < 1024 * 1024 * 1024:
        return f"{bytes_per_sec / (1024 * 1024):.1f} MB/s"
    else:
        return f"{bytes_per_sec / (1024 * 1024 * 1024):.2f} GB/s"


def format_eta(seconds):
    """格式化剩余时间"""
    if seconds <= 0 or seconds > 86400:
        return '计算中...'
    if seconds < 60:
        return f"{int(seconds)}秒"
    elif seconds < 3600:
        return f"{int(seconds // 60)}分{int(seconds % 60)}秒"
    else:
        h = int(seconds // 3600)
        m = int((seconds % 3600) // 60)
        return f"{h}小时{m}分"


# ============================================================
#  三、解压进度监控器（v3.2 新增 · v3.3 全引擎兼容）
# ============================================================
def estimate_uncompressed_size(archive):
    """尽量算出「解压后总大小」作为进度条分母（精确支持 ZIP，其余返回 0）

    ZIP 中央目录里带着每个条目的原始大小，即使文件被加密/改名也能读到，
    有了它进度条就是精确百分比而不是估算。
    """
    try:
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z:
                total = 0
                for info in z.infolist():
                    try:
                        total += max(0, int(info.file_size or 0))
                    except Exception:
                        continue
                return total
    except Exception:
        pass
    return 0


class ExtractProgressMonitor:
    """实时监控解压进度，保证所有解压引擎都有进度可看：

    * 命令行引擎（UnRAR / Rar / 7z / bz.exe）
        → 解析引擎输出里的百分比（\r、\n、\b 任意分隔，支持 45 / 45.2 两种写法）
    * 图形界面引擎（WinRAR.exe / Bandizip.exe）
        → 没有标准输出，按输出目录体积增长估算
    * 分母优先级：ZIP 精确解压后大小 > 历史压缩比学习值(ratio_hint) > 默认 3 倍
    """

    def __init__(self, archive_size, outdir, progress_cb=None, cancel_event=None,
                 expected_size=0, ratio_hint=3.0):
        try:
            self.archive_size = int(archive_size or 0)
        except Exception:
            self.archive_size = 0
        try:
            self.expected_size = int(expected_size or 0)
        except Exception:
            self.expected_size = 0
        try:
            self.ratio_hint = float(ratio_hint or 3.0)
        except Exception:
            self.ratio_hint = 3.0
        self.ratio_hint = max(0.2, min(50.0, self.ratio_hint))
        self.outdir = outdir
        self.progress_cb = progress_cb          # callback(percent, speed_str, status_str)
        self.cancel_event = cancel_event
        self._running = False
        self._thread = None
        self._percent = 0.0
        self._speed_str = ''
        self._status_str = ''
        self._engine_percent = 0.0
        self._exact_percent = False
        self._start_time = 0
        self._last_size = 0
        self._last_time = 0

    # ---------- 引擎输出的百分比 ----------
    def update_engine_percent(self, percent):
        """由引擎输出解析出的百分比（UnRAR / 7-Zip / Bandizip 通用）"""
        try:
            p = float(percent)
        except Exception:
            return
        if 0.0 <= p <= 100.0:
            self._engine_percent = max(self._engine_percent, p)

    # 兼容旧调用名
    def update_unrar_percent(self, percent):
        self.update_engine_percent(percent)

    def reset_engine_percent(self):
        self._engine_percent = 0.0

    # ---------- 生命周期 ----------
    def start(self):
        self._running = True
        self._start_time = time.time()
        self._last_time = self._start_time
        self._last_size = 0
        self._percent = 0.0
        self._engine_percent = 0.0
        self._exact_percent = False
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    # ---------- 预计总大小 ----------
    def total_expected(self):
        if self.expected_size > 0:
            return float(self.expected_size)
        if self.archive_size > 0:
            return float(self.archive_size) * self.ratio_hint
        return 0.0

    def _monitor_loop(self):
        while self._running:
            if self.cancel_event and self.cancel_event.is_set():
                break
            time.sleep(1.0)
            if not self._running:
                break
            try:
                current_size = get_dir_size(self.outdir)
                current_time = time.time()
                total_expected = self.total_expected()

                dt = current_time - self._last_time
                speed = (current_size - self._last_size) / dt if dt > 0 else 0
                self._last_size = current_size
                self._last_time = current_time

                # 百分比来源：引擎输出 > 解压后总大小估算
                if self._engine_percent > 0:
                    percent = self._engine_percent
                    self._exact_percent = True
                elif total_expected > 0:
                    cap = 99.0 if self.expected_size > 0 else 95.0
                    percent = min(cap, current_size / total_expected * 100.0)
                    # 输出体积已超过预期，直接显示到顶（避免长时间停在中途）
                    if self.expected_size > 0 and current_size >= total_expected:
                        percent = 99.0
                else:
                    percent = 0.0
                self._percent = max(self._percent, percent)   # 单调递增，不闪回

                size_str = get_file_size_str(current_size)
                speed_str = format_speed(speed) if speed > 0 else '...'
                if percent > 0 and speed > 0 and total_expected > current_size:
                    eta_str = format_eta((total_expected - current_size) / speed)
                else:
                    eta_str = '...'

                self._speed_str = speed_str
                self._status_str = f"{size_str} | {speed_str} | 剩余 {eta_str}"

                if self.progress_cb:
                    self.progress_cb(self._percent, speed_str, self._status_str)

            except Exception:
                pass

    @property
    def percent(self):
        return self._percent

    @property
    def status(self):
        return self._status_str


# ============================================================
#  四、解压引擎（WinRAR / 7-Zip / Bandizip 全兼容）
# ============================================================
ENGINE_LABELS = {
    'winrar':   'WinRAR 图形界面',
    'unrar':    'RAR 命令行 (UnRAR.exe / Rar.exe)',
    '7zip':     '7-Zip 命令行 (7z.exe)',
    'bandizip': 'Bandizip (bz.exe / Bandizip.exe)',
}

# 「首选引擎」下拉项
ENGINE_PREFS = [
    ('auto',     '自动检测'),
    ('winrar',   'WinRAR'),
    ('7zip',     '7-Zip'),
    ('bandizip', 'Bandizip'),
]
ENGINE_PREF_KEYS = [k for k, _ in ENGINE_PREFS]
ENGINE_PREF_LABELS = dict(ENGINE_PREFS)

# 每个引擎识别哪些可执行文件
ENGINE_EXES = {
    'winrar':   ['WinRAR.exe'],
    'unrar':    ['UnRAR.exe', 'UnRAR64.exe', 'Rar.exe'],
    '7zip':     ['7z.exe', '7za.exe'],
    'bandizip': ['bz.exe', 'Bandizip.exe'],
}
# 常见安装子目录
ENGINE_SUBDIRS = {
    'winrar':   ('WinRAR',),
    'unrar':    ('WinRAR',),
    '7zip':     ('7-Zip',),
    'bandizip': ('Bandizip',),
}
# 同一个家族内的引擎优先级（winrar 家族含 GUI 与命令行两种）
ENGINE_GROUP_KEYS = {
    'winrar':   ('winrar', 'unrar'),
    '7zip':     ('7zip',),
    'bandizip': ('bandizip',),
}

# 各引擎进度输出格式不同，统一用这个正则取百分比：
#   UnRAR  : "  45%" / "45%"
#   7-Zip  : " 45% 12 - name"（-bsp1，用 \r 或 \b 刷新）
#   Bandizip: "45.2%" / "45,2%"（bz.exe 命令行）
# 图形界面引擎（WinRAR / Bandizip GUI）的实时监测参数
GUI_NOTE_SECONDS = 30.0         # 等待状态的日志间隔

ENGINE_PERCENT_RE = re.compile(r'(\d{1,3}(?:[.,]\d{1,2})?)\s*%')


def percent_from_text(text):
    """从引擎输出片段里取百分比；取不到或超出 0-100 返回 None"""
    m = ENGINE_PERCENT_RE.search(text or '')
    if not m:
        return None
    try:
        value = float(m.group(1).replace(',', '.'))
    except Exception:
        return None
    if not (0.0 <= value <= 100.0):
        return None
    return value


class EngineManager:
    """统一管理 WinRAR / 7-Zip / Bandizip 三类解压引擎"""

    def __init__(self, exe_dir=None, pref='auto', manual_path=''):
        self.exe_dir = exe_dir or self._default_dir()
        self.pref = pref if pref in ENGINE_PREF_KEYS else 'auto'
        self.manual = ''
        self.found = {}
        self.auto_detect()
        if manual_path:
            try:
                self.apply_manual(manual_path)
            except AppError:
                pass

    # ---------- 探测 ----------
    @staticmethod
    def _default_dir():
        if getattr(sys, 'frozen', False):
            return str(Path(sys.executable).parent)
        return str(Path(__file__).parent)

    @staticmethod
    def _program_roots():
        roots = []
        for var in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)', 'LOCALAPPDATA'):
            v = os.environ.get(var)
            if v:
                roots.append(v)
                if var == 'LOCALAPPDATA':
                    roots.append(os.path.join(v, 'Programs'))
        roots += [r'C:\Program Files', r'C:\Program Files (x86)']
        seen, out = set(), []
        for r in roots:
            key = r.lower().rstrip('\\/')
            if key and key not in seen:
                seen.add(key)
                out.append(r)
        return out

    @staticmethod
    def _registry_paths(key):
        """从注册表兜底查找（App Paths / 安装目录）"""
        if os.name != 'nt':
            return []
        try:
            import winreg
        except Exception:
            return []
        probes = []
        for exe in ENGINE_EXES.get(key, []):
            probes.append((r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\%s' % exe, ''))
        if key == '7zip':
            probes.append((r'SOFTWARE\7-Zip', 'Path'))
        if key == 'winrar':
            probes += [(r'SOFTWARE\WinRAR', 'exe64'), (r'SOFTWARE\WinRAR', 'exe32')]
        if key == 'bandizip':
            probes += [(r'SOFTWARE\Bandizip', 'Path'), (r'SOFTWARE\Bandizip', 'ExePath')]

        found = []
        views = [0]
        for name in ('KEY_WOW64_64KEY', 'KEY_WOW64_32KEY'):
            v = getattr(winreg, name, 0)
            if v:
                views.append(v)
        for sub, value in probes:
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for view in views:
                    try:
                        with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | view) as h:
                            data, _t = winreg.QueryValueEx(h, value)
                            if isinstance(data, str) and data.strip():
                                found.append(data.strip().strip('"'))
                    except Exception:
                        continue
        return found

    def _find(self, key, names):
        # 1) 自带/便携：exe 同目录
        for n in names:
            p = Path(self.exe_dir) / n
            if p.is_file():
                return str(p)
        # 2) 常见安装目录
        for root in self._program_roots():
            for sub in ENGINE_SUBDIRS.get(key, ()):
                for n in names:
                    p = Path(root) / sub / n
                    if p.is_file():
                        return str(p)
        # 3) 注册表
        for p in self._registry_paths(key):
            if os.path.isfile(p):
                return p
            base = os.path.dirname(p)
            for n in names:
                q = os.path.join(base, n)
                if os.path.isfile(q):
                    return q
        # 4) 系统 PATH
        for n in names:
            w = shutil.which(n)
            if w:
                return w
        return None

    def auto_detect(self):
        self.found = {}
        for key, names in ENGINE_EXES.items():
            p = self._find(key, names)
            if p:
                self.found[key] = p
        if self.manual and os.path.isfile(self.manual):
            try:
                self._register_manual(self.manual)
            except AppError:
                self.manual = ''
        return dict(self.found)

    # ---------- 手动指定 ----------
    @staticmethod
    def classify(name):
        n = (name or '').lower()
        if n.startswith('7z'):
            return '7zip'
        if n.startswith('bandizip') or n == 'bz.exe' or n.startswith('bz.'):
            return 'bandizip'
        if 'winrar' in n:
            return 'winrar'
        if 'unrar' in n or n == 'rar.exe' or n.startswith('rar.'):
            return 'unrar'
        return None

    def _register_manual(self, exe_path):
        key = self.classify(os.path.basename(exe_path))
        if not key:
            raise AppError(ErrorCode.ENGINE_INVALID,
                           '需 WinRAR.exe / UnRAR.exe / Rar.exe / 7z.exe / Bandizip.exe / bz.exe')
        self.found[key] = exe_path
        if key == 'winrar' and not self.found.get('unrar'):
            for n in ('UnRAR.exe', 'UnRAR64.exe', 'Rar.exe'):
                q = os.path.join(os.path.dirname(exe_path), n)
                if os.path.isfile(q):
                    self.found['unrar'] = q
                    break
        return key

    def apply_manual(self, exe_path):
        exe_path = os.path.abspath(exe_path)
        if not os.path.isfile(exe_path):
            raise AppError(ErrorCode.ENGINE_INVALID, '所选文件不存在')
        key = self._register_manual(exe_path)
        self.manual = exe_path
        return '已使用手动指定: %s（%s）' % (os.path.basename(exe_path),
                                              ENGINE_LABELS.get(key, key))

    # ---------- 状态 ----------
    def set_pref(self, pref):
        self.pref = pref if pref in ENGINE_PREF_KEYS else 'auto'

    @property
    def winrar(self):
        return self.found.get('winrar')

    @property
    def unrar(self):
        return self.found.get('unrar')

    @property
    def available(self):
        return bool(self.found)

    def engine_order(self, fmt=None):
        """按「首选引擎」+ 格式给出引擎尝试顺序"""
        fmt = (fmt or '').lower()
        groups = ['winrar', '7zip', 'bandizip']
        if self.pref in groups:
            groups = [self.pref] + [g for g in groups if g != self.pref]
        # 改动(FIX-C7)：UnRAR / Rar.exe 只支持 RAR 格式，绝不能用于 zip/7z。
        # 原实现 fmt != 'rar' 时仍排 ('winrar','unrar')，于是 7z 文件会落到
        # UnRAR 上；UnRAR 报错时输出里带着文件自身路径，越界预检把这段错误
        # 文本当成条目名 → 误报"含盘符"→ 拒绝解压（用户遇到的 bug#1）。
        order = []
        for g in groups:
            if g == 'winrar':
                keys = ('unrar', 'winrar') if fmt == 'rar' else ('winrar',)
            else:
                keys = ENGINE_GROUP_KEYS[g]
            for k in keys:
                # 双保险：非 rar 格式时硬过滤掉 rar-only 引擎
                if fmt and fmt != 'rar' and k in ('unrar', 'rar'):
                    continue
                if self.found.get(k) and k not in order:
                    order.append(k)
        return order

    def summary(self):
        lines = []
        for key in ('winrar', 'unrar', '7zip', 'bandizip'):
            p = self.found.get(key)
            lines.append('%s: %s' % (ENGINE_LABELS[key],
                                     os.path.basename(p) if p else '未检测到'))
        if self.manual:
            lines.append('手动指定: ' + self.manual)
        return '\n'.join(lines)

    def summary_line(self):
        names = []
        for key in ('winrar', 'unrar', '7zip', 'bandizip'):
            if self.found.get(key):
                names.append('%s(%s)' % (ENGINE_LABELS[key].split(' ')[0],
                                         os.path.basename(self.found[key])))
        picked = self.engine_order(None)
        head = '当前引擎: ' + (ENGINE_PREF_LABELS.get(self.pref, self.pref))
        if names:
            head += ' — 已检测: ' + ' | '.join(names)
            if picked:
                head += ' → 实际使用: ' + ENGINE_LABELS.get(picked[0], picked[0])
        else:
            head += ' — 未检测到任何解压引擎，请点"选择引擎..."手动指定'
        return head

    # ---------- 解压 ----------
    def extract(self, archive, outdir, password=None, fmt=None, line_cb=None,
                timeout_min=180, cancel_event=None, progress_monitor=None):
        if not self.available:
            raise AppError(ErrorCode.ENGINE_NOT_FOUND)
        order = self.engine_order(fmt)
        if not order:
            raise AppError(ErrorCode.ENGINE_NOT_FOUND)

        runners = {
            'unrar': self._run_unrar,
            'winrar': self._run_winrar,
            '7zip': self._run_7z,
            'bandizip': self._run_bandizip,
        }
        last = None
        password_err = None
        for i, key in enumerate(order):
            if cancel_event and cancel_event.is_set():
                raise AppError(ErrorCode.CANCELLED)
            exe = self.found.get(key)
            if not exe or not os.path.isfile(exe):
                continue
            if line_cb:
                line_cb('引擎: %s → %s' % (ENGINE_LABELS.get(key, key), os.path.basename(exe)))
            # 每次重试从空目录开始。失败的引擎可能留下不完整的文件。
            with tempfile.TemporaryDirectory(prefix='.尝试-', dir=outdir) as tmp:
                try:
                    files = runners[key](exe, archive, tmp, password, line_cb,
                                         timeout_min, cancel_event, progress_monitor)
                except AppError as e:
                    if e.code == ErrorCode.CANCELLED:
                        raise
                    last = e
                    if e.code in (ErrorCode.PASSWORD_WRONG, ErrorCode.PASSWORD_ENCRYPTED,
                                  ErrorCode.EXTRACT_NO_OUTPUT):
                        password_err = password_err or e
                except Exception as e:
                    last = AppError(ErrorCode.EXTRACT_FAILED,
                                    '%s: %s' % (ENGINE_LABELS.get(key, key), e))
                else:
                    if cancel_event and cancel_event.is_set():
                        raise AppError(ErrorCode.CANCELLED)
                    source = Path(tmp)
                    destination = Path(outdir)
                    entries = list(source.iterdir())
                    for entry in entries:
                        target = destination / entry.name
                        if os.path.lexists(target):
                            raise AppError(ErrorCode.EXTRACT_FAILED, f'输出路径已存在：{target}')
                    for entry in entries:
                        entry.rename(destination / entry.name)
                    return [str(destination / Path(f).relative_to(source)) for f in files]
            if i < len(order) - 1 and line_cb:
                line_cb('  %s 失败: %s → 换下一个引擎重试' %
                        (ENGINE_LABELS.get(key, key), last))

        if password_err is not None:
            raise password_err
        raise last if last else AppError(ErrorCode.ENGINE_NOT_FOUND)

    # ---------- 各引擎实现 ----------
    def _run_unrar(self, exe, archive, outdir, password, line_cb, timeout_min,
                   cancel_event, progress_monitor=None):
        cmd = [exe, 'x', '-o+', '-y']
        if password:
            cmd.append('-p' + password)
        cmd += [archive, outdir + os.sep]
        return self._run_console_engine('unrar', exe, cmd, archive, outdir,
                                        cancel_event, timeout_min, progress_monitor, line_cb)

    def _run_7z(self, exe, archive, outdir, password, line_cb, timeout_min,
                cancel_event, progress_monitor=None):
        cmd = [exe, 'x', '-y', '-bd', '-bsp1', '-o' + outdir.rstrip('\\/')]
        # 始终给出 -p，避免 7-Zip 交互式索要密码而卡住
        cmd.append('-p' + (password or ''))
        cmd.append(archive)
        return self._run_console_engine('7zip', exe, cmd, archive, outdir,
                                        cancel_event, timeout_min, progress_monitor, line_cb)

    def _run_bandizip(self, exe, archive, outdir, password, line_cb, timeout_min,
                      cancel_event, progress_monitor=None):
        cmd = [exe, 'x', '-y', '-o:' + outdir.rstrip('\\/')]
        if password:
            cmd.append('-p:' + password)
        cmd.append(archive)
        if os.path.basename(exe).lower().startswith('bz'):
            return self._run_console_engine('bandizip', exe, cmd, archive, outdir,
                                            cancel_event, timeout_min,
                                            progress_monitor, line_cb)
        return self._run_gui_engine('bandizip', exe, cmd, archive, outdir,
                                    cancel_event, timeout_min, progress_monitor, line_cb)

    def _run_winrar(self, exe, archive, outdir, password, line_cb, timeout_min,
                    cancel_event, progress_monitor=None):
        cmd = [exe, 'x', '-ibck', '-inul', '-y', '-o+',
               '-p' + (password or '-'), archive, outdir + os.sep]
        return self._run_gui_engine('winrar', exe, cmd, archive, outdir,
                                    cancel_event, timeout_min, progress_monitor, line_cb)

    # ---------- 通用执行器 ----------
    def _read_output(self, proc, out_q):
        """后台线程持续抽干管道，避免引擎写满缓冲区卡死"""
        try:
            with proc.stdout as stdout:
                while True:
                    chunk = stdout.read1(1024)
                    if not chunk:
                        break
                    out_q.put(chunk)
        except Exception:
            pass
        finally:
            out_q.put(None)

    def _run_console_engine(self, key, exe, cmd, archive, outdir, cancel_event,
                            timeout_min, progress_monitor=None, line_cb=None):
        """命令行引擎：流式读取输出、解析百分比、判定退出码

        兼容各引擎的进度刷新方式：UnRAR/7-Zip 的 \r 回车刷新、7-Zip 的 \b
        退格刷新、以及完全不刷新的长行输出；同时用后台线程读管道 + 队列超时，
        保证取消/超时依然能秒级响应。
        """
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    creationflags=NO_WINDOW)
        except Exception as e:
            raise AppError(ErrorCode.PROCESS_START_FAILED, str(e))

        lines = []
        deadline = time.monotonic() + timeout_min * 60
        out_q = queue.Queue()
        reader = threading.Thread(target=self._read_output, args=(proc, out_q), daemon=True)
        reader.start()

        decoder = codecs.getincrementaldecoder('utf-8')('replace')
        buf = ''

        def _emit(seg):
            seg = (seg or '').strip()
            if not seg:
                return
            lines.append(seg)
            if line_cb:
                line_cb(seg)
            if progress_monitor:
                p = percent_from_text(seg)
                if p is not None:
                    progress_monitor.update_engine_percent(p)

        try:
            while True:
                wait = self._engine_wait_interval(deadline, cancel_event)
                try:
                    chunk = out_q.get(timeout=wait)
                except queue.Empty:
                    continue
                if chunk is None:
                    break
                text = decoder.decode(chunk)
                if not text:
                    continue
                buf += text
                parts = re.split(r'[\r\n\b]+', buf)
                buf = parts.pop()
                for seg in parts:
                    _emit(seg)
                if len(buf) > 8192:
                    # 引擎长时间不换行：截断保留，防止内存膨胀
                    _emit(buf[-8192:])
                    buf = ''
                elif buf and progress_monitor:
                    p = percent_from_text(buf)
                    if p is not None:
                        progress_monitor.update_engine_percent(p)
            _emit(buf + decoder.decode(b'', True))
            # 管道到达 EOF 时，引擎仍可能在写文件或校验数据。
            code = self._wait_for_engine(proc, deadline, cancel_event)
        finally:
            if proc.poll() is None:
                self._kill_engine_processes(key, proc)
                proc.wait(timeout=10)

        if code != 0:
            blob = '\n'.join(lines).lower()
            if (key == 'unrar' and code == 11) or any(kw in blob for kw in PASSWORD_ERROR_KEYWORDS):
                raise AppError(ErrorCode.PASSWORD_WRONG)
            tail = ' | '.join(lines[-6:])
            raise AppError(ErrorCode.EXTRACT_FAILED, f'引擎退出码 {code} {tail}')
        return self._output_files(outdir, exe)

    @staticmethod
    def _engine_wait_interval(deadline, cancel_event):
        if cancel_event and cancel_event.is_set():
            raise AppError(ErrorCode.CANCELLED)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AppError(ErrorCode.EXTRACT_TIMEOUT)
        return min(remaining, 0.2)

    def _wait_for_engine(self, proc, deadline, cancel_event, on_wait=None):
        while True:
            wait = self._engine_wait_interval(deadline, cancel_event)
            try:
                return proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                if on_wait:
                    on_wait()

    def _run_gui_engine(self, key, exe, cmd, archive, outdir, cancel_event,
                        timeout_min, progress_monitor=None, line_cb=None):
        """只等待本次启动的引擎，以退出码确认解压结果。"""
        label = ENGINE_LABELS.get(key, key)
        if line_cb:
            line_cb(f'{label} 正在解压，等待本次引擎退出...')
        start = time.monotonic()
        try:
            proc = subprocess.Popen(cmd, close_fds=True, creationflags=NO_WINDOW)
        except OSError as e:
            raise AppError(ErrorCode.PROCESS_START_FAILED, str(e)) from e

        last_note = start

        def log_wait():
            nonlocal last_note
            now = time.monotonic()
            if line_cb and now - last_note >= GUI_NOTE_SECONDS:
                last_note = now
                line_cb('  仍在等待 %s 完成：已等待 %.0f 秒，当前输出 %s'
                        % (label, now - start, get_file_size_str(get_dir_size(outdir))))

        try:
            code = self._wait_for_engine(proc, start + timeout_min * 60, cancel_event, log_wait)
        finally:
            if proc.poll() is None:
                self._kill_engine_processes(key, proc, line_cb)
                proc.wait(timeout=10)

        if key == 'winrar' and code == 11:
            raise AppError(ErrorCode.PASSWORD_WRONG)
        if code != 0:
            raise AppError(ErrorCode.EXTRACT_FAILED, f'{label} 退出码 {code}')
        return self._output_files(outdir, exe)

    # ---------- 进程清理 ----------
    @classmethod
    def _kill_engine_processes(cls, key, proc=None, line_cb=None):
        """结束本引擎相关进程（取消/超时/异常时调用）

        返回结束失败的进程名列表，便于把"取消不掉"的原因写进日志。
        """
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            # 连子进程一起结束，避免引擎另起一个进程继续解压
            if os.name == 'nt':
                try:
                    subprocess.run(['taskkill', '/F', '/T', '/PID', str(proc.pid)],
                                   capture_output=True, timeout=10, creationflags=NO_WINDOW)
                except Exception:
                    pass
        if os.name != 'nt':
            return []
        # 改动(FIX-C5)：原实现用 taskkill /F /IM <name> 按镜像名杀，
        # 会结束【系统内所有】同名引擎 —— 用户另一个窗口正在用 WinRAR
        # 解压重要文件时会被一起强杀，那一路的数据写一半就损坏了。
        # 改为：只杀本工具启动进程的后代（wmic 查 ParentProcessId 链），
        # 拿不到后代信息时宁可不杀，也不做全局屠杀。
        failed = []
        if proc is not None:
            try:
                _pids = cls._descendant_pids(proc.pid)
            except Exception:
                _pids = []
            for _pid in _pids:
                try:
                    subprocess.run(['taskkill', '/F', '/PID', str(_pid)],
                                   capture_output=True, timeout=5,
                                   creationflags=NO_WINDOW)
                except Exception:
                    failed.append('PID %s' % _pid)
        if failed and line_cb:
            line_cb('  [WARN] 无法结束后代进程: %s（请到任务管理器手动结束）'
                    % ', '.join(failed))
        return failed

    @staticmethod
    def _descendant_pids(root_pid):
        """列出 root_pid 的所有后代 PID（Windows，用 wmic 的父子关系）。

        改动(FIX-C5)：用于精准结束本工具启动的引擎进程树，
        避免 taskkill /IM 的全局误杀。
        """
        if os.name != 'nt':
            return []
        try:
            r = subprocess.run(
                ['wmic', 'process', 'get', 'ProcessId,ParentProcessId', '/format:csv'],
                capture_output=True, text=True, timeout=8,
                creationflags=NO_WINDOW, errors='replace')
        except Exception:
            return []
        children = {}
        for line in (r.stdout or '').splitlines():
            parts = [p.strip() for p in line.split(',')]
            if len(parts) < 3:
                continue
            try:
                ppid, pid = int(parts[1]), int(parts[2])
            except (ValueError, IndexError):
                continue
            children.setdefault(ppid, []).append(pid)
        out, stack = [], [int(root_pid)]
        seen = set()
        while stack:
            cur = stack.pop()
            for c in children.get(cur, []):
                if c not in seen:
                    seen.add(c)
                    out.append(c)
                    stack.append(c)
        return out

    @staticmethod
    def _output_files(outdir, exe):
        files = sorted(str(path) for path in Path(outdir).rglob('*') if path.is_file())
        if not files:
            raise AppError(ErrorCode.EXTRACT_NO_OUTPUT,
                           f'{os.path.basename(exe)} 未产出任何文件')
        return files


# ============================================================
#  五、密码记忆（来自 v2.9，加密存储）
# ============================================================
def _dpapi_encrypt(plain: str) -> str:
    """使用 Windows DPAPI 加密；失败则 base64 混淆"""
    if os.name == 'nt':
        try:
            import ctypes.wintypes
            blob_in = ctypes.create_string_buffer(plain.encode('utf-16-le') + b'\x00\x00')
            class DATA_BLOB(ctypes.Structure):
                _fields_ = [('cbData', ctypes.wintypes.DWORD),
                            ('pbData', ctypes.POINTER(ctypes.c_char))]
            din = DATA_BLOB(len(plain.encode('utf-16-le')) + 2,
                            ctypes.cast(blob_in, ctypes.POINTER(ctypes.c_char)))
            dout = DATA_BLOB()
            if ctypes.windll.crypt32.CryptProtectData(
                    ctypes.byref(din), None, None, None, None, 0, ctypes.byref(dout)):
                data = ctypes.string_at(dout.pbData, dout.cbData)
                ctypes.windll.kernel32.LocalFree(dout.pbData)
                return 'dpapi:' + base64.b64encode(data).decode()
        except Exception:
            pass
    return 'b64:' + base64.b64encode(plain.encode()).decode()

def _dpapi_decrypt(stored: str) -> str:
    try:
        if stored.startswith('dpapi:'):
            import ctypes.wintypes
            raw = base64.b64decode(stored[6:])
            buf = ctypes.create_string_buffer(raw)
            class DATA_BLOB(ctypes.Structure):
                _fields_ = [('cbData', ctypes.wintypes.DWORD),
                            ('pbData', ctypes.POINTER(ctypes.c_char))]
            din = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
            dout = DATA_BLOB()
            if ctypes.windll.crypt32.CryptUnprotectData(
                    ctypes.byref(din), None, None, None, None, 0, ctypes.byref(dout)):
                out = ctypes.string_at(dout.pbData, dout.cbData)
                ctypes.windll.kernel32.LocalFree(dout.pbData)
                return out.decode('utf-16-le')[:-1]
            return ''
        if stored.startswith('b64:'):
            return base64.b64decode(stored[4:]).decode()
    except Exception:
        pass
    return stored  # 旧版明文兼容


class PasswordKeeper:
    def __init__(self):
        base = os.environ.get('APPDATA') or str(Path.home())
        self.dir = Path(base) / 'MultiExtract'
        self.dir.mkdir(parents=True, exist_ok=True)
        self.file = self.dir / 'passwords.json'
        self.buckets = {}
        self._load()

    def _load(self):
        try:
            if self.file.exists():
                d = json.loads(self.file.read_text(encoding='utf-8'))
                if isinstance(d, dict):
                    self.buckets = {str(k): [_dpapi_decrypt(x) for x in v if isinstance(x, str)]
                                    for k, v in d.items() if isinstance(v, list)}
                elif isinstance(d, list):
                    self.buckets['1'] = [_dpapi_decrypt(x) for x in d if isinstance(x, str)]
        except Exception:
            pass

    def _persist(self):
        try:
            enc = {k: [_dpapi_encrypt(x) for x in v]
                   for k, v in self.buckets.items()}
            self.file.write_text(json.dumps(enc, ensure_ascii=False), encoding='utf-8')
        except Exception:
            pass

    def remember_typed(self, step, pw):
        if not pw:
            return
        key = str(step)
        if key not in self.buckets:
            self.buckets[key] = []
        if pw not in self.buckets[key]:
            self.buckets[key].append(pw)
            self.buckets[key] = self.buckets[key][:50]
            self._persist()

    def record_success(self, step, pw):
        if not pw:
            return
        key = str(step)
        if key not in self.buckets:
            self.buckets[key] = []
        if pw in self.buckets[key]:
            self.buckets[key].remove(pw)
        self.buckets[key].insert(0, pw)
        self.buckets[key] = self.buckets[key][:50]
        self._persist()

    def bucket(self, step):
        return self.buckets.get(str(step), []).copy()

    def default_for(self, step):
        b = self.bucket(step)
        return b[0] if b else ''

    def candidates_for(self, step, typed):
        out = []
        if typed:
            out.append(typed)
        for p in self.bucket(step):
            if p not in out:
                out.append(p)
        if not out:
            out = [None]
        return out


# ============================================================
#  六、外观设置：主题 / 字体 / 自定义背景图（v3.3 新增）
# ============================================================
def app_data_dir():
    r"""配置目录：%APPDATA%\MultiExtract（其它系统退回用户主目录）"""
    base = os.environ.get('APPDATA') or str(Path.home())
    d = Path(base) / 'MultiExtract'
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    return d


# 可选依赖：Pillow（有则支持 JPG/BMP/WebP 背景图与高质量缩放）
try:
    from PIL import Image as PILImage
    from PIL import ImageTk as PILImageTk
    from PIL import ImageEnhance as PILImageEnhance
    HAS_PIL = True
except Exception:                                    # pragma: no cover
    PILImage = PILImageTk = PILImageEnhance = None
    HAS_PIL = False


DEFAULT_SETTINGS = {
    'engine': '',
    'engine_pref': 'auto',
    'layers': 1,
    'keep_final_only': True,
    'organize_final': True,
    'final_outdir': '',
    'theme': 'light',
    'custom_image': '',
    'image_mode': 'cover',
    'image_dim': 0,
    'image_blend': 0,
    'font_ui': '',
    'font_ui_size': 10,
    'font_ui_bold': False,
    'font_log': '',
    'font_log_size': 10,
    'window_geometry': '',
}


class Settings:
    """config.json 读写（与密码文件同目录）"""

    def __init__(self, path=None):
        self.path = Path(path) if path else (app_data_dir() / 'config.json')
        self.data = dict(DEFAULT_SETTINGS)
        self.load()

    def load(self):
        try:
            if self.path.exists():
                d = json.loads(self.path.read_text(encoding='utf-8'))
                if isinstance(d, dict):
                    for k, v in d.items():
                        self.data[k] = v
        except Exception:
            pass
        return self.data

    def save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=2),
                                 encoding='utf-8')
            return True
        except Exception:
            return False

    def get(self, key, default=None):
        if key in self.data and self.data[key] is not None:
            return self.data[key]
        return DEFAULT_SETTINGS.get(key, default)

    def set(self, key, value):
        self.data[key] = value

    def update(self, other):
        self.data.update(dict(other or {}))

    def copy(self):
        return dict(self.data)


# ---------- 颜色工具 ----------
def hex_to_rgb(c, default=(128, 128, 128)):
    try:
        s = str(c or '').strip()
        if s.startswith('#'):
            s = s[1:]
        if len(s) == 3:
            s = ''.join(ch * 2 for ch in s)
        if len(s) < 6:
            return default
        return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
    except Exception:
        return default


def rgb_to_hex(rgb):
    return '#%02x%02x%02x' % tuple(max(0, min(255, int(round(v)))) for v in list(rgb)[:3])


def mix_hex(c1, c2, t):
    a, b = hex_to_rgb(c1), hex_to_rgb(c2)
    t = max(0.0, min(1.0, float(t)))
    return rgb_to_hex([a[i] + (b[i] - a[i]) * t for i in range(3)])


def shade_hex(c, amount):
    """amount > 0 变亮，< 0 变暗"""
    amount = max(-1.0, min(1.0, float(amount)))
    if amount >= 0:
        return mix_hex(c, '#ffffff', amount)
    return mix_hex(c, '#000000', -amount)


def luma(c):
    r, g, b = hex_to_rgb(c)
    return (0.299 * r + 0.587 * g + 0.114 * b) / 255.0


def contrast_text(bg):
    return '#1b2430' if luma(bg) > 0.55 else '#f2f5f9'


# ---------- 内置主题 ----------
THEMES = {
    'light': {
        'name': '浅色',
        'base': '#f2f4f8', 'panel': '#ffffff', 'fg': '#1f2933', 'muted': '#6b7280',
        'entry_bg': '#ffffff', 'entry_fg': '#111827', 'accent': '#2f6fd0',
        'accent_fg': '#ffffff', 'border': '#ccd4e0', 'button_bg': '#e8eef7',
        'log_bg': '#ffffff', 'log_fg': '#1f2933', 'select_bg': '#cfe0ff',
        'select_fg': '#10233d', 'progress': '#4caf50', 'file_progress': '#2196f3',
    },
    'dark': {
        'name': '深色',
        'base': '#1e2229', 'panel': '#262b34', 'fg': '#e6e9ef', 'muted': '#9aa3b2',
        'entry_bg': '#2f3540', 'entry_fg': '#eef1f6', 'accent': '#4f9dff',
        'accent_fg': '#0b1220', 'border': '#3a4150', 'button_bg': '#333a46',
        'log_bg': '#171b21', 'log_fg': '#d7dce5', 'select_bg': '#2b4a77',
        'select_fg': '#ffffff', 'progress': '#43b581', 'file_progress': '#4f9dff',
    },
    'eye': {
        'name': '护眼绿',
        'base': '#e9f1e4', 'panel': '#f8fcf4', 'fg': '#233524', 'muted': '#5d7a5f',
        'entry_bg': '#fcfff9', 'entry_fg': '#1d2c1e', 'accent': '#3f7d46',
        'accent_fg': '#ffffff', 'border': '#c3d6bd', 'button_bg': '#dcebd5',
        'log_bg': '#fbfdf8', 'log_fg': '#22321f', 'select_bg': '#cbe3c2',
        'select_fg': '#16240f', 'progress': '#4caf50', 'file_progress': '#2e8b57',
    },
    'warm': {
        'name': '暖阳橙',
        'base': '#fdf3e7', 'panel': '#fffaf3', 'fg': '#4a3520', 'muted': '#8a7358',
        'entry_bg': '#fffdf9', 'entry_fg': '#3d2c18', 'accent': '#d97706',
        'accent_fg': '#ffffff', 'border': '#ecd7bb', 'button_bg': '#f7e3c8',
        'log_bg': '#fffdf8', 'log_fg': '#463118', 'select_bg': '#f6dcb4',
        'select_fg': '#3a2708', 'progress': '#f59e0b', 'file_progress': '#fb923c',
    },
    'ocean': {
        'name': '海洋蓝',
        'base': '#e6f2f7', 'panel': '#f7fcff', 'fg': '#123243', 'muted': '#4f7285',
        'entry_bg': '#ffffff', 'entry_fg': '#0e2a39', 'accent': '#0e7490',
        'accent_fg': '#ffffff', 'border': '#bcd8e5', 'button_bg': '#d3e9f2',
        'log_bg': '#fbfeff', 'log_fg': '#10303f', 'select_bg': '#bfe3f0',
        'select_fg': '#0a2430', 'progress': '#06b6d4', 'file_progress': '#0ea5e9',
    },
    'violet': {
        'name': '紫夜',
        'base': '#efeaf9', 'panel': '#faf8ff', 'fg': '#2f2547', 'muted': '#6b5f8a',
        'entry_bg': '#ffffff', 'entry_fg': '#251c3a', 'accent': '#6d28d9',
        'accent_fg': '#ffffff', 'border': '#d6ccec', 'button_bg': '#e4dbf6',
        'log_bg': '#fdfcff', 'log_fg': '#2b2242', 'select_bg': '#d9caf7',
        'select_fg': '#1d1533', 'progress': '#8b5cf6', 'file_progress': '#a78bfa',
    },
    'image': {
        'name': '自定义图片',
        'base': '#eef1f5', 'panel': '#ffffff', 'fg': '#1f2933', 'muted': '#6b7280',
        'entry_bg': '#ffffff', 'entry_fg': '#111827', 'accent': '#2f6fd0',
        'accent_fg': '#ffffff', 'border': '#ccd4e0', 'button_bg': '#e8eef7',
        'log_bg': '#ffffff', 'log_fg': '#1f2933', 'select_bg': '#cfe0ff',
        'select_fg': '#10233d', 'progress': '#4caf50', 'file_progress': '#2196f3',
    },
}
THEME_ORDER = ('light', 'dark', 'eye', 'warm', 'ocean', 'violet', 'image')

IMAGE_MODES = [
    ('cover',   '铺满窗口'),
    ('banner',  '顶部横幅'),
    ('contain', '完整显示'),
    ('tile',    '平铺'),
    ('off',     '不显示背景图'),
]
IMAGE_MODE_KEYS = [k for k, _ in IMAGE_MODES]
IMAGE_MODE_LABELS = dict(IMAGE_MODES)

# 找不到用户指定字体时，按此顺序挑选系统字体
UI_FONT_CANDIDATES = [
    'Microsoft YaHei UI', 'Microsoft YaHei', '微软雅黑', 'Segoe UI', 'DengXian', '等线',
    'Source Han Sans SC', 'Noto Sans CJK SC', '思源黑体', 'SimHei', '黑体',
    'PingFang SC', 'Hiragino Sans GB', 'SimSun', '宋体', 'Arial', 'DejaVu Sans',
]
LOG_FONT_CANDIDATES = [
    'Consolas', 'Cascadia Mono', 'JetBrains Mono', 'Fira Code', 'Courier New',
    'Noto Sans Mono CJK SC', 'DejaVu Sans Mono', 'Microsoft YaHei UI', 'SimSun',
]
FONT_PRESETS_UI = [
    'Microsoft YaHei UI', 'Microsoft YaHei', '等线', '宋体', '黑体', '楷体', '仿宋',
    '思源黑体', 'Source Han Sans SC', 'Noto Sans CJK SC', 'Segoe UI', 'Arial',
]
FONT_PRESETS_LOG = [
    'Consolas', 'Cascadia Mono', 'JetBrains Mono', 'Fira Code', 'Courier New',
    'DejaVu Sans Mono', 'Microsoft YaHei UI', 'SimSun',
]


def palette_from_color(color):
    """按图片主色调生成一套完整的界面配色"""
    color = color or '#3a6ea8'
    if luma(color) >= 0.5:
        pal = {
            'base': mix_hex(color, '#ffffff', 0.90),
            'panel': mix_hex(color, '#ffffff', 0.97),
            'fg': '#1e2833',
            'muted': mix_hex(color, '#39424e', 0.45),
            'entry_bg': '#ffffff',
            'entry_fg': '#12181f',
            'accent': shade_hex(color, -0.35),
            'accent_fg': '#ffffff',
            'border': mix_hex(color, '#ffffff', 0.66),
            'button_bg': mix_hex(color, '#ffffff', 0.80),
            'log_bg': '#ffffff',
            'log_fg': '#1e2833',
            'select_bg': mix_hex(color, '#ffffff', 0.55),
            'select_fg': '#0d141b',
            'progress': '#4caf50',
            'file_progress': shade_hex(color, -0.15),
        }
    else:
        pal = {
            'base': mix_hex(color, '#000000', 0.76),
            'panel': mix_hex(color, '#000000', 0.64),
            'fg': '#e9edf3',
            'muted': mix_hex(color, '#e9edf3', 0.60),
            'entry_bg': mix_hex(color, '#000000', 0.58),
            'entry_fg': '#f2f5f9',
            'accent': mix_hex(color, '#ffffff', 0.45),
            'accent_fg': '#0b1017',
            'border': mix_hex(color, '#ffffff', 0.28),
            'button_bg': mix_hex(color, '#000000', 0.48),
            'log_bg': mix_hex(color, '#000000', 0.84),
            'log_fg': '#dde4ee',
            'select_bg': mix_hex(color, '#ffffff', 0.30),
            'select_fg': '#0b1017',
            'progress': '#43b581',
            'file_progress': mix_hex(color, '#ffffff', 0.45),
        }
    pal['name'] = '自定义图片'
    return pal


class Appearance:
    """主题 + 字体 + 背景图的统一管理器（支持设置窗口的草稿预览）"""

    def __init__(self, root, settings):
        self.root = root
        self.settings = settings
        self.draft = None
        self.families = []
        self.photo = None            # 当前绘制用的背景图（保持引用防 GC）
        self.image_info = '未设置背景图片'
        self.image_error = ''
        self.banner_h = 0
        self._src_photo = None
        self._src_pil = None
        self._loaded_path = None
        self._dominant = None
        self._canvas = None
        self._last_draw = None
        self.collect_fonts()

    # ---------- 取值 ----------
    def get(self, key, default=None):
        if self.draft is not None and key in self.draft:
            return self.draft[key]
        return self.settings.get(key, default)

    def collect_fonts(self):
        try:
            from tkinter import font as tkfont
            self.families = sorted(set(tkfont.families(self.root)))
        except Exception:
            self.families = []
        return self.families

    def _pick_family(self, want, candidates, fallback):
        fams = {f.lower(): f for f in self.families}
        if want:
            hit = fams.get(str(want).lower())
            return hit if hit else str(want)
        for c in candidates:
            hit = fams.get(c.lower())
            if hit:
                return hit
        if self.families:
            return self.families[0]
        return fallback

    def ui_family(self):
        return self._pick_family(self.get('font_ui'), UI_FONT_CANDIDATES, 'Arial')

    def log_family(self):
        return self._pick_family(self.get('font_log'), LOG_FONT_CANDIDATES, 'Courier New')

    def default_ui_family(self):
        """忽略配置，挑一款系统里最合适的中文界面字体"""
        return self._pick_family('', UI_FONT_CANDIDATES, 'Arial')

    def default_log_family(self):
        return self._pick_family('', LOG_FONT_CANDIDATES, 'Courier New')

    def ui_font(self, delta=0, bold=None):
        try:
            size = int(self.get('font_ui_size') or 10) + delta
        except Exception:
            size = 10 + delta
        use_bold = self.get('font_ui_bold') if bold is None else bold
        return (self.ui_family(), max(6, size), 'bold' if use_bold else 'normal')

    def log_font(self, delta=0):
        try:
            size = int(self.get('font_log_size') or 10) + delta
        except Exception:
            size = 10 + delta
        return (self.log_family(), max(6, size))

    # ---------- 背景图 ----------
    def load_image(self, path):
        """载入背景图：Pillow 优先（任意格式），否则用 Tk 原生（PNG/GIF）"""
        self._src_photo = None
        self._src_pil = None
        self._loaded_path = path
        self._dominant = None
        self.photo = None
        self._last_draw = None
        self.image_error = ''
        if not path:
            self.image_info = '未设置背景图片'
            return False
        if not os.path.isfile(path):
            self.image_error = '图片不存在: %s' % path
            self.image_info = self.image_error
            return False
        if HAS_PIL:
            try:
                img = PILImage.open(path)
                img.load()
                img = img.convert('RGB')
                if max(img.size) > 1920:                      # 预缩放，保证后续重绘够快
                    scale = 1920.0 / max(img.size)
                    img = img.resize((max(1, int(img.size[0] * scale)),
                                      max(1, int(img.size[1] * scale))), PILImage.LANCZOS)
                self._src_pil = img
                self.image_info = '已载入 %s（%dx%d · Pillow 解码）' % (
                    os.path.basename(path), img.size[0], img.size[1])
                return True
            except Exception as e:
                self._src_pil = None
                self.image_error = 'Pillow 解码失败: %s' % e
        ext = Path(path).suffix.lower()
        if ext not in ('.png', '.gif', '.ppm', '.pgm', '.pbm'):
            msg = ('该图片格式需要 Pillow 支持（当前环境未安装）。\n'
                   '可执行 pip install pillow，或改用 PNG / GIF 图片。')
            self.image_error = msg
            self.image_info = msg
            return False
        try:
            self._src_photo = tk.PhotoImage(file=path)
            self._src_photo = self._src_photo.copy()
            self.image_info = '已载入 %s（%dx%d）' % (
                os.path.basename(path), self._src_photo.width(), self._src_photo.height())
            return True
        except Exception as e:
            self.image_error = '图片载入失败: %s' % e
            self.image_info = self.image_error
            return False

    def _load_native_source(self):
        """Pillow 不可用或出图失败时，退回 Tk 原生解码（PNG / GIF / PPM）"""
        if self._src_photo is not None:
            return True
        path = self._loaded_path or (self.get('custom_image') or '')
        ext = Path(path).suffix.lower() if path else ''
        if ext not in ('.png', '.gif', '.ppm', '.pgm', '.pbm'):
            return False
        try:
            self._src_photo = tk.PhotoImage(file=path)
            return True
        except Exception:
            return False

    def _ensure_loaded(self):
        path = self.get('custom_image') or ''
        if path and self._loaded_path != path:
            self.load_image(path)
        return self._loaded_path == path and path

    def dominant_color(self):
        """图片主色调（用于「跟随图片配色」）"""
        if self._dominant:
            return self._dominant
        if not self._ensure_loaded():
            return None
        rgb = None
        try:
            if self._src_pil is not None:
                rgb = self._src_pil.resize((1, 1), PILImage.LANCZOS).getpixel((0, 0))[:3]
            elif self._src_photo is not None:
                rgb = self._sample_photo_color(self._src_photo)
        except Exception:
            rgb = None
        self._dominant = rgb_to_hex(rgb) if rgb else None
        return self._dominant

    @staticmethod
    def _sample_photo_color(photo):
        w, h = photo.width(), photo.height()
        if w <= 0 or h <= 0:
            return None
        sx, sy = max(1, w // 20), max(1, h // 20)
        rs = gs = bs = n = 0
        for y in range(0, h, sy):
            for x in range(0, w, sx):
                try:
                    v = photo.get(x, y)
                except Exception:
                    continue
                if isinstance(v, str):
                    parts = v.replace(',', ' ').split()
                else:
                    try:
                        parts = list(v)
                    except Exception:
                        continue
                if len(parts) < 3:
                    continue
                try:
                    rs += int(float(parts[0]))
                    gs += int(float(parts[1]))
                    bs += int(float(parts[2]))
                    n += 1
                except Exception:
                    continue
        if not n:
            return None
        return (rs // n, gs // n, bs // n)

    def _dim_factor(self):
        try:
            dim = int(self.get('image_dim') or 0)
        except Exception:
            dim = 0
        dim = max(0, min(90, dim))
        return 1.0 - dim / 100.0

    def _scaled_photo(self, tw, th, mode):
        """按显示模式缩放背景图，返回 (photo, w, h)"""
        tw, th = max(1, int(tw)), max(1, int(th))
        banner_h = self.banner_height(th)

        if self._src_pil is not None:
            try:
                sw, sh = self._src_pil.size
                if sw <= 0 or sh <= 0:
                    raise ValueError('图片尺寸异常')
                if mode == 'tile':
                    factor = 220.0 / max(1, min(sw, sh))
                    w, h = (max(8, int(sw * min(1.0, factor))),
                            max(8, int(sh * min(1.0, factor))))
                elif mode == 'banner':
                    factor = tw / float(sw)
                    w, h = max(1, int(sw * factor)), max(1, int(sh * factor))
                elif mode == 'contain':
                    factor = min(tw / float(sw), th / float(sh))
                    w, h = max(1, int(sw * factor)), max(1, int(sh * factor))
                else:
                    factor = max(tw / float(sw), th / float(sh))
                    w, h = max(1, int(sw * factor)), max(1, int(sh * factor))
                img = self._src_pil.resize((w, h), PILImage.BILINEAR)
                dim = self._dim_factor()
                if dim < 0.999:
                    img = PILImageEnhance.Brightness(img).enhance(dim)
                return PILImageTk.PhotoImage(img), w, h
            except Exception as e:
                # Pillow 出图失败（缺 Tk 支持等）→ 退回 Tk 原生解码，别让界面崩掉
                self.image_error = 'PIL 出图失败，已改用原生解码: %s' % e

        if self._src_photo is None and not self._load_native_source():
            return None, 0, 0
        sw, sh = self._src_photo.width(), self._src_photo.height()
        if sw <= 0 or sh <= 0:
            return None, 0, 0
        if mode == 'tile':
            return self._src_photo, sw, sh
        if mode == 'banner':
            factor = tw / float(sw)
        elif mode == 'contain':
            factor = min(tw / float(sw), th / float(sh))
        else:
            factor = max(tw / float(sw), th / float(sh))
        if factor >= 1.0:
            k = max(1, int(math.ceil(factor - 1e-6)))
            img = self._src_photo.zoom(k, k)
        else:
            inv = 1.0 / factor
            k = int(math.floor(inv + 1e-6)) if mode in ('cover', 'tile') else int(math.ceil(inv - 1e-6))
            k = max(1, k)
            img = self._src_photo.subsample(k, k)
        return img, img.width(), img.height()

    def banner_height(self, win_h):
        try:
            win_h = int(win_h)
        except Exception:
            win_h = 900
        return max(120, min(220, int(win_h * 0.24)))

    def attach_canvas(self, canvas):
        self._canvas = canvas

    def draw_background(self, width, height, force=False):
        """把背景图画到根窗口底层的 Canvas 上"""
        cv = self._canvas
        if cv is None:
            return 0
        pal = self.palette()
        mode = self.get('image_mode') or 'cover'
        path = self.get('custom_image') or ''
        # 缓存键必须包含主题底色：只换主题时也要重画画布底色
        key = (int(width), int(height), mode, path, int(self.get('image_dim') or 0),
               pal.get('base'), pal.get('panel'))
        if not force and key == self._last_draw:
            return self.banner_h
        self._last_draw = key
        self.banner_h = 0
        try:
            cv.delete('bgimg')
        except Exception:
            pass
        try:
            cv.configure(bg=pal.get('base', '#f2f4f8'), highlightthickness=0, bd=0)
        except Exception:
            pass
        if mode == 'off' or not path:
            self.photo = None
            self.banner_h = 0
            return 0
        self._ensure_loaded()
        photo, iw, ih = self._scaled_photo(width, height, mode)
        if photo is None:
            self.photo = None
            return 0
        self.photo = photo
        try:
            if mode == 'tile':
                step_x, step_y = max(40, iw), max(40, ih)
                y = 0
                while y < height + step_y:
                    x = 0
                    while x < width + step_x:
                        cv.create_image(x, y, image=photo, anchor='nw', tags='bgimg')
                        x += step_x
                    y += step_y
            elif mode == 'banner':
                self.banner_h = min(ih, self.banner_height(height))
                cv.create_image((width - iw) // 2, 0, image=photo, anchor='nw', tags='bgimg')
                cv.create_rectangle(0, self.banner_h, width, height,
                                    fill=pal.get('base', '#f2f4f8'), outline='', tags='bgimg')
            else:
                cv.create_image((width - iw) // 2, (height - ih) // 2,
                                image=photo, anchor='nw', tags='bgimg')
        except Exception:
            pass
        return self.banner_h

    # ---------- 调色板 ----------
    def palette(self):
        key = self.get('theme') or 'light'
        if key == 'image':
            dom = self.dominant_color()
            pal = palette_from_color(dom or '#3a6ea8')
        else:
            pal = dict(THEMES.get(key) or THEMES['light'])
        try:
            blend = int(self.get('image_blend') or 0)
        except Exception:
            blend = 0
        if blend > 0 and (self.get('custom_image') or ''):
            dom = self.dominant_color()
            if dom:
                t = min(0.5, blend / 100.0 * 0.5)
                for k in ('base', 'panel', 'button_bg', 'border', 'log_bg', 'entry_bg'):
                    if k in pal:
                        pal[k] = mix_hex(pal[k], dom, t)
                pal['accent'] = mix_hex(pal.get('accent', '#2f6fd0'), dom, t * 0.7)
        return pal

    # ---------- 应用到 ttk ----------
    def apply_theme(self):
        pal = self.palette()
        root = self.root
        try:
            root.configure(bg=pal['base'])
        except Exception:
            pass
        st = ttk.Style(root)
        try:
            if 'clam' in st.theme_names():
                st.theme_use('clam')
        except Exception:
            pass

        uf, sf, bf = self.ui_font(), self.ui_font(-1), self.ui_font(0, True)
        active_bg = pal['accent']
        active_fg = pal['accent_fg']

        try:
            st.configure('.', background=pal['base'], foreground=pal['fg'],
                         fieldbackground=pal['entry_bg'], font=uf,
                         bordercolor=pal['border'], focuscolor=pal['accent'],
                         troughcolor=pal['button_bg'], selectbackground=pal['select_bg'],
                         selectforeground=pal['select_fg'], lightcolor=pal['panel'],
                         darkcolor=pal['border'])
            st.configure('TFrame', background=pal['base'])
            st.configure('Card.TFrame', background=pal['panel'])
            st.configure('TLabel', background=pal['base'], foreground=pal['fg'])
            st.configure('Card.TLabel', background=pal['panel'], foreground=pal['fg'])
            st.configure('Muted.TLabel', background=pal['base'], foreground=pal['muted'], font=sf)
            st.configure('Hint.TLabel', background=pal['base'], foreground=pal['muted'], font=sf)
            st.configure('Title.TLabel', background=pal['base'], foreground=pal['accent'], font=bf)
            st.configure('Step.TLabel', background=pal['base'], foreground=pal['fg'], font=bf)

            st.configure('TLabelframe', background=pal['base'], bordercolor=pal['border'],
                         relief='solid', borderwidth=1, labelmargins=7)
            st.configure('TLabelframe.Label', background=pal['base'],
                         foreground=pal['accent'], font=bf)

            st.configure('TButton', background=pal['button_bg'], foreground=pal['fg'],
                         bordercolor=pal['border'], lightcolor=pal['button_bg'],
                         darkcolor=pal['border'], focuscolor=pal['accent'],
                         font=uf, padding=(10, 5))
            st.map('TButton',
                   background=[('disabled', pal['base']), ('pressed', active_bg), ('active', active_bg)],
                   foreground=[('disabled', pal['muted']), ('pressed', active_fg), ('active', active_fg)])
            st.configure('Cancel.TButton', foreground='#d92c2c' if luma(pal['base']) > 0.5 else '#ff8a8a')

            st.configure('TEntry', fieldbackground=pal['entry_bg'], foreground=pal['entry_fg'],
                         bordercolor=pal['border'], insertcolor=pal['fg'],
                         lightcolor=pal['border'], darkcolor=pal['border'])
            st.configure('TCombobox', fieldbackground=pal['entry_bg'], background=pal['button_bg'],
                         foreground=pal['entry_fg'], arrowcolor=pal['fg'],
                         bordercolor=pal['border'], lightcolor=pal['border'],
                         darkcolor=pal['border'], selectbackground=pal['select_bg'],
                         selectforeground=pal['select_fg'])
            st.map('TCombobox',
                   fieldbackground=[('readonly', pal['entry_bg']), ('disabled', pal['base'])],
                   foreground=[('readonly', pal['entry_fg']), ('disabled', pal['muted'])],
                   background=[('active', pal['button_bg'])])
            st.configure('TSpinbox', fieldbackground=pal['entry_bg'], foreground=pal['entry_fg'],
                         background=pal['button_bg'], arrowcolor=pal['fg'],
                         bordercolor=pal['border'], lightcolor=pal['border'],
                         darkcolor=pal['border'])

            for name in ('TRadiobutton', 'TCheckbutton'):
                st.configure(name, background=pal['base'], foreground=pal['fg'],
                             focuscolor=pal['accent'], font=uf,
                             indicatorbackground=pal['entry_bg'],
                             indicatorforeground=pal['accent'],
                             bordercolor=pal['border'])
                st.map(name, background=[('active', pal['base'])],
                       foreground=[('disabled', pal['muted'])],
                       indicatorbackground=[('selected', pal['accent']),
                                            ('pressed', pal['accent']),
                                            ('active', pal['entry_bg'])],
                       indicatorforeground=[('selected', pal['accent_fg'])])

            st.configure('TScale', background=pal['base'], troughcolor=pal['button_bg'],
                         bordercolor=pal['border'], lightcolor=pal['accent'],
                         darkcolor=pal['accent'])
            st.configure('Progress.Horizontal.TProgressbar', troughcolor=pal['button_bg'],
                         background=pal['progress'], bordercolor=pal['border'],
                         lightcolor=pal['progress'], darkcolor=pal['progress'])
            st.configure('FileProgress.Horizontal.TProgressbar', troughcolor=pal['button_bg'],
                         background=pal['file_progress'], bordercolor=pal['border'],
                         lightcolor=pal['file_progress'], darkcolor=pal['file_progress'])
            st.configure('TNotebook', background=pal['base'], bordercolor=pal['border'],
                         tabmargins=(6, 5, 6, 0))
            st.configure('TNotebook.Tab', background=pal['button_bg'], foreground=pal['muted'],
                         padding=(16, 7), font=uf, bordercolor=pal['border'])
            st.map('TNotebook.Tab', background=[('selected', pal['panel'])],
                   foreground=[('selected', pal['accent'])])
            st.configure('TScrollbar', background=pal['button_bg'], troughcolor=pal['base'],
                         bordercolor=pal['border'], arrowcolor=pal['fg'], gripcount=0)
            st.configure('TSeparator', background=pal['border'])
        except Exception:
            pass

        try:
            root.option_add('*Font', uf)
            root.option_add('*TCombobox*Listbox.background', pal['entry_bg'])
            root.option_add('*TCombobox*Listbox.foreground', pal['entry_fg'])
            root.option_add('*TCombobox*Listbox.selectBackground', pal['accent'])
            root.option_add('*TCombobox*Listbox.selectForeground', pal['accent_fg'])
            root.option_add('*TCombobox*Listbox.font', uf)
        except Exception:
            pass
        return pal


# ============================================================
#  七、设置窗口（主题 / 字体 / 引擎 / 关于）
# ============================================================
class SettingsWindow:
    """独立设置窗口；改动实时预览，「确定/应用」后写入 config.json"""

    TAB_KEYS = ('theme', 'font', 'engine', 'about')

    def __init__(self, app, tab=None):
        self.app = app
        self.root = app.root
        self.draft = dict(app.settings.data)
        self.original = dict(app.settings.data)
        self.win = tk.Toplevel(self.root)
        self.win.title('设置 — ' + APP_TITLE)
        # 窗口尺寸跟随屏幕自适应：小屏 / 高 DPI 下也不会把底部按钮栏挤出屏幕
        screen_w, screen_h = self._screen_size()
        win_w = min(860, max(640, screen_w - 80))
        win_h = min(720, max(520, screen_h - 120))
        self.win.geometry('%dx%d' % (win_w, win_h))
        self.win.minsize(min(620, win_w), min(480, win_h))
        try:
            self.win.transient(self.root)
        except Exception:
            pass
        try:
            app.set_window_icon(self.win)
        except Exception:
            pass
        self._save_job = None
        self._build()
        self._refresh_all()
        if tab:
            self.select_tab(tab)
        self.app.preview_settings(self.draft)
        # 关窗 = 保存并关闭（不再丢弃改动），要还原请点「取消（还原）」
        self.win.protocol('WM_DELETE_WINDOW', self._ok)
        self.win.bind('<Escape>', lambda e: self._cancel())
        try:
            self.win.update_idletasks()
            w, h = self.win.winfo_width(), self.win.winfo_height()
            x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
            y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 3
            self.win.geometry('+%d+%d' % (max(0, x), max(0, y)))
        except Exception:
            pass

    # ---------- 页签定位 ----------
    def tab_frame(self, key):
        return {'theme': getattr(self, 'tab_theme', None),
                'font': getattr(self, 'tab_font', None),
                'engine': getattr(self, 'tab_engine', None),
                'about': getattr(self, 'tab_about', None)}.get(key)

    def select_tab(self, key):
        """切到指定页签（主窗口「主题」按钮 / 「设置...」按钮用）"""
        frame = self.tab_frame(key)
        if frame is None:
            return False
        try:
            self.nb.select(frame)
            return True
        except Exception:
            return False

    # ---------- 构建 ----------
    def _screen_size(self):
        try:
            return int(self.win.winfo_screenwidth()), int(self.win.winfo_screenheight())
        except Exception:
            return 1366, 768

    def _build(self):
        # === 按钮栏先 pack 到底部 ===
        # pack 是「先到先得」：按钮栏先占位，就永远不会被上方内容挤出屏幕，
        # 这是之前「改了主题/字体却找不到应用按钮、关闭后又被还原」的根因。
        bar = ttk.Frame(self.win, padding=(12, 8, 12, 12))
        bar.pack(side='bottom', fill='x')
        self.status_var = tk.StringVar(value='改动会自动记忆')
        ttk.Label(bar, textvariable=self.status_var, style='Hint.TLabel').pack(side='left')
        ttk.Button(bar, text='恢复默认', command=self._restore_defaults).pack(side='left', padx=(10, 0))
        ttk.Button(bar, text='关于/帮助',
                   command=lambda: self.app._show_error_help()).pack(side='left', padx=6)
        ttk.Button(bar, text='取消', command=self._cancel).pack(side='right', padx=4)
        ttk.Button(bar, text='确定', command=self._ok).pack(side='right', padx=4)
        ttk.Button(bar, text='应用', command=self._apply).pack(side='right', padx=4)

        wrap = ttk.Frame(self.win, padding=(12, 12, 12, 0))
        wrap.pack(side='top', fill='both', expand=True)
        self.nb = ttk.Notebook(wrap)
        self.nb.pack(fill='both', expand=True)
        self._tab_theme()
        self._tab_font()
        self._tab_engine()
        self._tab_about()

    # ---------- 主题页 ----------
    def _tab_theme(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text='  主题模式  ')
        self.tab_theme = sf
        f = ttk.Frame(sf.inner, padding=14)
        f.pack(fill='both', expand=True)

        ttk.Label(f, text='主题模式', style='Title.TLabel').grid(row=0, column=0, sticky='w')
        self.theme_var = tk.StringVar(value=str(self.draft.get('theme') or 'light'))
        box = ttk.Frame(f)
        box.grid(row=1, column=0, columnspan=4, sticky='w', pady=(4, 12))
        for i, key in enumerate(THEME_ORDER):
            ttk.Radiobutton(box, text=THEMES[key]['name'], value=key, variable=self.theme_var,
                            command=self._live).grid(row=i // 3, column=i % 3,
                                                     sticky='w', padx=(0, 20), pady=3)

        ttk.Separator(f, orient='horizontal').grid(row=2, column=0, columnspan=4,
                                                   sticky='ew', pady=(2, 12))
        ttk.Label(f, text='自定义背景图片', style='Title.TLabel').grid(row=3, column=0,
                                                                     columnspan=4, sticky='w')
        self.image_var = tk.StringVar(value=str(self.draft.get('custom_image') or ''))
        row = ttk.Frame(f)
        row.grid(row=4, column=0, columnspan=4, sticky='ew', pady=(4, 4))
        ttk.Entry(row, textvariable=self.image_var).pack(side='left', fill='x', expand=True)
        ttk.Button(row, text='选择图片...', command=self._pick_image).pack(side='left', padx=4)
        ttk.Button(row, text='清除', command=self._clear_image).pack(side='left')

        self.image_info_var = tk.StringVar(value='')
        ttk.Label(f, textvariable=self.image_info_var, style='Hint.TLabel',
                  wraplength=620, justify='left').grid(row=5, column=0, columnspan=4, sticky='w')

        grid2 = ttk.Frame(f)
        grid2.grid(row=6, column=0, columnspan=4, sticky='ew', pady=(10, 0))
        ttk.Label(grid2, text='显示方式:').grid(row=0, column=0, sticky='w', pady=4)
        self.image_mode_var = tk.StringVar(
            value=IMAGE_MODE_LABELS.get(str(self.draft.get('image_mode') or 'cover'), IMAGE_MODES[0][1]))
        ttk.Combobox(grid2, textvariable=self.image_mode_var, state='readonly', width=24,
                     values=[label for _k, label in IMAGE_MODES]).grid(row=0, column=1, sticky='w', padx=8)
        self.image_mode_var.trace_add('write', lambda *a: self._live())

        ttk.Label(grid2, text='背景压暗:').grid(row=1, column=0, sticky='w', pady=4)
        self.dim_var = tk.DoubleVar(value=float(self.draft.get('image_dim') or 0))
        ttk.Scale(grid2, from_=0, to=80, variable=self.dim_var, length=200,
                  command=lambda *a: self._live()).grid(row=1, column=1, sticky='w', padx=8)
        self.dim_label = ttk.Label(grid2, text='0%', style='Hint.TLabel')
        self.dim_label.grid(row=1, column=2, sticky='w')

        ttk.Label(grid2, text='配色跟随图片:').grid(row=2, column=0, sticky='w', pady=4)
        self.blend_var = tk.DoubleVar(value=float(self.draft.get('image_blend') or 0))
        ttk.Scale(grid2, from_=0, to=100, variable=self.blend_var, length=200,
                  command=lambda *a: self._live()).grid(row=2, column=1, sticky='w', padx=8)
        self.blend_label = ttk.Label(grid2, text='0%', style='Hint.TLabel')
        self.blend_label.grid(row=2, column=2, sticky='w')

        pv = ttk.LabelFrame(f, text='背景预览', padding=6)
        pv.grid(row=7, column=0, columnspan=4, sticky='w', pady=(12, 0))
        self.preview = tk.Label(pv, text='无预览', width=34, height=6, anchor='center',
                                relief='solid', borderwidth=1)
        self.preview.pack()

        f.columnconfigure(0, weight=1)
        f.columnconfigure(3, weight=1)
        sf.bind_wheel_tree()

    # ---------- 字体页 ----------
    def _tab_font(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text='  字体  ')
        self.tab_font = sf
        f = ttk.Frame(sf.inner, padding=14)
        f.pack(fill='both', expand=True)
        fams = self.app.appearance.families or ['Arial']
        self._families = fams

        ttk.Label(f, text='界面字体', style='Title.TLabel').grid(row=0, column=0, columnspan=3, sticky='w')
        grid = ttk.Frame(f)
        grid.grid(row=1, column=0, columnspan=3, sticky='ew', pady=(4, 10))

        ttk.Label(grid, text='常用:').grid(row=0, column=0, sticky='w', pady=4)
        self.font_ui_var = tk.StringVar(value=str(self.draft.get('font_ui') or
                                                  self.app.appearance.ui_family()))
        cb1 = ttk.Combobox(grid, textvariable=self.font_ui_var, width=28,
                           values=self._present(FONT_PRESETS_UI, fams))
        cb1.grid(row=0, column=1, sticky='w', padx=8)
        cb1.bind('<<ComboboxSelected>>', lambda e: self._live())

        ttk.Label(grid, text='全部字体:').grid(row=1, column=0, sticky='w', pady=4)
        cb2 = ttk.Combobox(grid, textvariable=self.font_ui_var, width=34, values=fams)
        cb2.grid(row=1, column=1, sticky='w', padx=8)
        cb2.bind('<<ComboboxSelected>>', lambda e: self._live())

        ttk.Label(grid, text='字号:').grid(row=2, column=0, sticky='w', pady=4)
        self.font_ui_size_var = tk.IntVar(value=int(self.draft.get('font_ui_size') or 10))
        sp = ttk.Spinbox(grid, from_=7, to=24, width=6, textvariable=self.font_ui_size_var,
                         command=self._live)
        sp.grid(row=2, column=1, sticky='w', padx=8)
        self.font_ui_size_var.trace_add('write', lambda *a: self._live())

        self.font_bold_var = tk.BooleanVar(value=bool(self.draft.get('font_ui_bold')))
        ttk.Checkbutton(grid, text='加粗', variable=self.font_bold_var,
                        command=self._live).grid(row=2, column=2, sticky='w')

        ttk.Separator(f, orient='horizontal').grid(row=2, column=0, columnspan=3,
                                                   sticky='ew', pady=10)
        ttk.Label(f, text='日志字体', style='Title.TLabel').grid(row=3, column=0, columnspan=3, sticky='w')
        grid2 = ttk.Frame(f)
        grid2.grid(row=4, column=0, columnspan=3, sticky='ew', pady=(4, 10))

        ttk.Label(grid2, text='常用:').grid(row=0, column=0, sticky='w', pady=4)
        self.font_log_var = tk.StringVar(value=str(self.draft.get('font_log') or
                                                   self.app.appearance.log_family()))
        cb3 = ttk.Combobox(grid2, textvariable=self.font_log_var, width=28,
                           values=self._present(FONT_PRESETS_LOG, fams))
        cb3.grid(row=0, column=1, sticky='w', padx=8)
        cb3.bind('<<ComboboxSelected>>', lambda e: self._live())

        ttk.Label(grid2, text='全部字体:').grid(row=1, column=0, sticky='w', pady=4)
        cb4 = ttk.Combobox(grid2, textvariable=self.font_log_var, width=34, values=fams)
        cb4.grid(row=1, column=1, sticky='w', padx=8)
        cb4.bind('<<ComboboxSelected>>', lambda e: self._live())

        ttk.Label(grid2, text='字号:').grid(row=2, column=0, sticky='w', pady=4)
        self.font_log_size_var = tk.IntVar(value=int(self.draft.get('font_log_size') or 10))
        ttk.Spinbox(grid2, from_=7, to=24, width=6, textvariable=self.font_log_size_var,
                    command=self._live).grid(row=2, column=1, sticky='w', padx=8)
        self.font_log_size_var.trace_add('write', lambda *a: self._live())

        pv = ttk.LabelFrame(f, text='预览', padding=8)
        pv.grid(row=5, column=0, columnspan=3, sticky='ew', pady=(6, 0))
        self.font_preview = tk.Label(pv, text='多层解压工具 v3.4  ·  MultiExtract 0123456789',
                                     anchor='w', justify='left', padx=6, pady=10)
        self.font_preview.pack(fill='x')
        self.font_preview_log = tk.Label(pv, text='[日志] 第 1/3 层  已解压 128.4 MB | 12.6 MB/s | 剩余 8秒',
                                         anchor='w', justify='left', padx=6, pady=6)
        self.font_preview_log.pack(fill='x')

        f.columnconfigure(0, weight=1)
        sf.bind_wheel_tree()

    @staticmethod
    def _int_of(var, default):
        """Spinbox/Entry 内容非法或为空时回退默认值，避免实时预览中断"""
        try:
            return int(float(var.get()))
        except Exception:
            return default

    @staticmethod
    def _present(presets, installed):
        have = {f.lower() for f in installed}
        out = [p for p in presets if p.lower() in have]
        out += [p for p in presets if p.lower() not in have]
        return out

    # ---------- 引擎页 ----------
    def _tab_engine(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text='  解压引擎  ')
        self.tab_engine = sf
        f = ttk.Frame(sf.inner, padding=14)
        f.pack(fill='both', expand=True)

        ttk.Label(f, text='首选引擎', style='Title.TLabel').grid(row=0, column=0, sticky='w')
        self.pref_var = tk.StringVar(
            value=ENGINE_PREF_LABELS.get(str(self.draft.get('engine_pref') or 'auto'),
                                         ENGINE_PREF_LABELS['auto']))
        cbp = ttk.Combobox(f, textvariable=self.pref_var, state='readonly', width=24,
                           values=[label for _k, label in ENGINE_PREFS])
        cbp.grid(row=1, column=0, sticky='w', pady=(4, 10))
        cbp.bind('<<ComboboxSelected>>', lambda e: self._live())

        ttk.Label(f, text='手动指定引擎程序',
                  style='Title.TLabel').grid(row=2, column=0, sticky='w')
        self.manual_var = tk.StringVar(value=str(self.draft.get('engine') or ''))
        row = ttk.Frame(f)
        row.grid(row=3, column=0, sticky='ew', pady=(4, 6))
        ttk.Entry(row, textvariable=self.manual_var).pack(side='left', fill='x', expand=True)
        ttk.Button(row, text='浏览...', command=self._pick_engine).pack(side='left', padx=4)
        ttk.Button(row, text='清空', command=self._clear_engine).pack(side='left')

        ttk.Label(f, text='检测结果', style='Title.TLabel').grid(row=4, column=0, sticky='w', pady=(8, 0))
        self.engine_text = tk.Text(f, height=8, wrap='word', relief='solid', borderwidth=1)
        self.engine_text.grid(row=5, column=0, sticky='nsew', pady=(4, 6))
        brows = ttk.Frame(f)
        brows.grid(row=6, column=0, sticky='w')
        ttk.Button(brows, text='重新检测', command=self._redetect).pack(side='left')
        ttk.Button(brows, text='打开引擎选择窗口...',
                   command=lambda: self.app.open_engine_picker()).pack(side='left', padx=6)
        ttk.Label(f, text='提示：程序会自动识别 WinRAR、7-Zip、Bandizip，'
                          '任意安装其中一种即可；也可把便携版 exe 放到本程序同目录。',
                  style='Hint.TLabel', wraplength=700, justify='left').grid(row=7, column=0,
                                                                            sticky='w', pady=(8, 0))
        f.columnconfigure(0, weight=1)
        sf.bind_wheel_tree()

    # ---------- 关于页 ----------
    def _tab_about(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text='  关于  ')
        self.tab_about = sf
        f = ttk.Frame(sf.inner, padding=14)
        f.pack(fill='both', expand=True)
        txt = tk.Text(f, wrap='word', relief='flat', borderwidth=0, height=18)
        txt.pack(fill='both', expand=True)
        about = (
            '%s  (v%s)\n'
            '======================================================\n'
            '多引擎多层嵌套压缩包自动解压工具。\n\n'
            '【本版新增】\n'
            '  · 主题模式：内置 6 套配色，支持自定义背景图片上传\n'
            '    （铺满 / 横幅 / 完整显示 / 平铺，可压暗、可跟随图片配色）\n'
            '  · 字体设置：界面字体与日志字体可分别选择系统已安装字体、字号、加粗\n'
            '  · 设置窗口：主题 / 字体 / 引擎 / 关于 四个标签页，改动实时预览\n'
            '  · 多引擎兼容：WinRAR、7-Zip、Bandizip 自动检测与切换\n'
            '  · 全新软件图标（16/24/32/48/64/128/256 全尺寸 ico）\n\n'
            '【引擎说明】\n'
            '  WinRAR    : WinRAR.exe（GUI）/ UnRAR.exe / Rar.exe\n'
            '  7-Zip     : 7z.exe（带 -bsp1 百分比进度解析）\n'
            '  Bandizip  : bz.exe（命令行）/ Bandizip.exe（GUI）\n'
            '  优先级可在「解压引擎」页调整，失败会自动换下一个引擎。\n\n'
            '【配置文件】\n'
            '  %%APPDATA%%\\MultiExtract\\config.json   主题 / 字体 / 引擎设置\n'
            '  %%APPDATA%%\\MultiExtract\\passwords.json  各层密码（DPAPI 加密）\n'
            '  %%APPDATA%%\\MultiExtract\\logs\\          运行日志\n'
        ) % (APP_TITLE, APP_VERSION)
        txt.insert('end', about)
        txt.configure(state='disabled')
        sf.bind_wheel_tree()

    # ---------- 交互 ----------
    def _pick_image(self):
        fp = filedialog.askopenfilename(
            title='选择背景图片',
            filetypes=[('图片文件', '*.png *.jpg *.jpeg *.bmp *.gif *.webp *.tif *.tiff'),
                       ('PNG', '*.png'), ('所有文件', '*.*')])
        if not fp:
            return
        self.image_var.set(os.path.abspath(fp))
        self._live()

    def _clear_image(self):
        self.image_var.set('')
        self._live()

    def _pick_engine(self):
        fp = filedialog.askopenfilename(
            title='选择解压引擎（WinRAR.exe / 7z.exe / Bandizip.exe / bz.exe ...）',
            filetypes=[('解压引擎', '*.exe'), ('所有文件', '*.*')])
        if fp:
            self.manual_var.set(os.path.abspath(fp))
            self._live()

    def _clear_engine(self):
        self.manual_var.set('')
        self._live()

    def _redetect(self):
        self.app.engine.auto_detect()
        self._refresh_engine_text()
        self.app._refresh_engine_label()
        self.app._log('重新检测解压引擎:')
        self.app._log(self.app.engine.summary())

    def _sync_draft(self):
        d = self.draft
        d['theme'] = self.theme_var.get()
        d['custom_image'] = self.image_var.get().strip()
        label = self.image_mode_var.get()
        d['image_mode'] = next((k for k, v in IMAGE_MODES if v == label), 'cover')
        d['image_dim'] = int(float(self.dim_var.get()))
        d['image_blend'] = int(float(self.blend_var.get()))
        d['font_ui'] = self.font_ui_var.get().strip()
        d['font_ui_size'] = self._int_of(self.font_ui_size_var, 10) or 10
        d['font_ui_bold'] = bool(self.font_bold_var.get())
        d['font_log'] = self.font_log_var.get().strip()
        d['font_log_size'] = self._int_of(self.font_log_size_var, 10) or 10
        d['engine_pref'] = next((k for k, v in ENGINE_PREFS if v == self.pref_var.get()), 'auto')
        d['engine'] = self.manual_var.get().strip()
        return d

    def _live(self, *_a):
        self._sync_draft()
        self.dim_label.configure(text='%d%%' % int(float(self.dim_var.get())))
        self.blend_label.configure(text='%d%%' % int(float(self.blend_var.get())))
        self.app.preview_settings(self.draft)
        self._refresh_preview()
        self._schedule_save()

    # ---------- 自动记忆（防抖写入 config.json）----------
    def _schedule_save(self):
        try:
            if self._save_job:
                self.win.after_cancel(self._save_job)
        except Exception:
            pass
        try:
            self._save_job = self.win.after(600, self._auto_save)
        except Exception:
            self._save_job = None
        try:
            self.status_var.set('改动已应用，正在记忆...')
        except Exception:
            pass

    def _auto_save(self):
        self._save_job = None
        try:
            self._sync_draft()
            # 注意：不更新 self.original —— 「取消」始终还原到打开本窗口时的状态
            self.app.commit_settings(self.draft, quiet=True)
            self.status_var.set('已自动记忆 ✓')
        except Exception:
            try:
                self.status_var.set('自动记忆失败，请点「应用」')
            except Exception:
                pass

    def _refresh_preview(self):
        ap = self.app.appearance
        self.font_preview.configure(font=ap.ui_font(), bg=ap.palette()['panel'],
                                    fg=ap.palette()['fg'])
        self.font_preview_log.configure(font=ap.log_font(), bg=ap.palette()['log_bg'],
                                        fg=ap.palette()['log_fg'])
        path = str(self.draft.get('custom_image') or '')
        self.image_info_var.set(ap.image_info if path else '未设置背景图片')
        thumb = None
        if path and os.path.isfile(path):
            try:
                if HAS_PIL:
                    im = PILImage.open(path).convert('RGB')
                    im.thumbnail((300, 150))
                    thumb = PILImageTk.PhotoImage(im)
                elif Path(path).suffix.lower() in ('.png', '.gif'):
                    ph = tk.PhotoImage(file=path)
                    k = max(1, ph.width() // 300)
                    thumb = ph.subsample(k, k)
            except Exception as e:
                self.preview.configure(image='', text='预览失败: %s' % e)
                self._thumb = None
                return
        self._thumb = thumb
        if thumb is not None:
            self.preview.configure(image=thumb, text='')
        else:
            self.preview.configure(image='', text='无预览')

    def _refresh_engine_text(self):
        lines = ['当前首选引擎: ' + ENGINE_PREF_LABELS.get(self.draft.get('engine_pref', 'auto'), '自动检测')]
        lines.append('-' * 56)
        for key in ('winrar', 'unrar', '7zip', 'bandizip'):
            p = self.app.engine.found.get(key)
            lines.append('%-34s %s' % (ENGINE_LABELS[key] + ':', p if p else '未检测到'))
        lines.append('')
        order = self.app.engine.engine_order(None)
        lines.append('实际尝试顺序: ' + (' → '.join(ENGINE_LABELS.get(k, k) for k in order)
                                    if order else '（无可用引擎）'))
        if not HAS_PIL:
            lines.append('')
            lines.append('提示: 未安装 Pillow，背景图仅支持 PNG/GIF；pip install pillow 可解锁 JPG/BMP/WebP。')
        self.engine_text.configure(state='normal')
        self.engine_text.delete('1.0', 'end')
        self.engine_text.insert('end', '\n'.join(lines))
        self.engine_text.configure(state='disabled')

    def _refresh_all(self):
        self.dim_label.configure(text='%d%%' % int(float(self.dim_var.get())))
        self.blend_label.configure(text='%d%%' % int(float(self.blend_var.get())))
        self._refresh_preview()
        self._refresh_engine_text()

    def _restore_defaults(self):
        keep_engine = self.draft.get('engine', '')
        self.draft = dict(DEFAULT_SETTINGS)
        self.draft['engine'] = keep_engine
        self.theme_var.set(self.draft['theme'])
        self.image_var.set('')
        self.image_mode_var.set(IMAGE_MODE_LABELS['cover'])
        self.dim_var.set(0)
        self.blend_var.set(0)
        self.font_ui_var.set(self.app.appearance.default_ui_family())
        self.font_ui_size_var.set(10)
        self.font_bold_var.set(False)
        self.font_log_var.set(self.app.appearance.default_log_family())
        self.font_log_size_var.set(10)
        self.pref_var.set(ENGINE_PREF_LABELS['auto'])
        self._live()

    def _apply(self):
        self._sync_draft()
        self.app.commit_settings(self.draft)
        self.original = dict(self.draft)
        try:
            self.status_var.set('设置已保存 ✓')
        except Exception:
            pass

    def _ok(self):
        self._apply()
        self._close()

    def _cancel(self):
        """还原：回到打开设置窗口时的状态，并把还原结果写回 config.json"""
        try:
            self.app.commit_settings(self.original)
        except Exception:
            self.app.preview_settings(None)
        self._close()

    def _close(self):
        try:
            self.app.settings_window = None
            self.win.destroy()
        except Exception:
            pass


class ScrollFrame(ttk.Frame):
    """带纵向滚动条的页签容器

    设置窗口在小屏幕 / 高 DPI 缩放下经常一屏放不下，
    用 Canvas + Scrollbar 包一层，保证每一项都能滚到、点到。
    """

    def __init__(self, master, **kw):
        ttk.Frame.__init__(self, master, **kw)
        self.canvas = tk.Canvas(self, highlightthickness=0, bd=0)
        self.vbar = ttk.Scrollbar(self, orient='vertical', command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vbar.set)
        self.canvas.pack(side='left', fill='both', expand=True)
        self.vbar.pack(side='right', fill='y')
        self.inner = ttk.Frame(self.canvas)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor='nw')
        try:
            self.inner.bind('<Configure>', self._on_inner)
            self.canvas.bind('<Configure>', self._on_canvas)
        except Exception:
            pass

    def _on_inner(self, _ev=None):
        try:
            self.canvas.configure(scrollregion=self.canvas.bbox('all'))
        except Exception:
            pass

    def _on_canvas(self, ev):
        try:
            self.canvas.itemconfigure(self._win, width=ev.width)
        except Exception:
            pass

    def bind_wheel_tree(self):
        """把滚轮事件绑到所有子控件上（Tk 的滚轮只发给指针下的那个控件）"""

        def _wheel(ev):
            delta = 0
            num = getattr(ev, 'num', None)
            if num == 4:
                delta = -1
            elif num == 5:
                delta = 1
            else:
                raw = getattr(ev, 'delta', 0) or 0
                if raw:
                    delta = -1 if raw > 0 else 1
            if delta:
                try:
                    self.canvas.yview_scroll(delta * 3, 'units')
                except Exception:
                    pass
            return 'break'

        def walk(w):
            for seq in ('<MouseWheel>', '<Button-4>', '<Button-5>'):
                try:
                    w.bind(seq, _wheel, add='+')
                except Exception:
                    pass
            for child in w.winfo_children():
                walk(child)

        walk(self.inner)
        return True


class FitLabel(ttk.Label):
    """定宽 + 自动省略的展示型标签（v3.5.1 自适应）

    · `chars` 给定宽度（字符数），不随文本长度撑开父容器
    · 文本放不下时按像素实测截断并补「…」，窗口拉伸时实时重算
    · 只用于状态 / 提示文字；输入控件不要用它
    """

    def __init__(self, master, var=None, text='', chars=None, style=None,
                 anchor='w', **kw):
        if chars is not None:
            kw['width'] = chars
        if style:
            kw['style'] = style
        ttk.Label.__init__(self, master, text=text, anchor=anchor, **kw)
        self._src = var
        self._full = ''
        self._shown = None
        self._font = None
        try:
            self._full = var.get() if var is not None else text
        except Exception:
            self._full = text
        self.configure(text=self._full)
        if var is not None:
            try:
                var.trace_add('write', self._on_var)
            except Exception:
                try:
                    var.trace('w', lambda *a: self._on_var())
                except Exception:
                    pass
        self.bind('<Configure>', self._on_cfg, add='+')

    # ---------- 内部 ----------
    def _on_var(self, *_a):
        try:
            self._full = self._src.get()
        except Exception:
            return
        self._render()

    def _on_cfg(self, _ev=None):
        self._render()

    def _measure(self, s):
        try:
            if self._font is None:
                import tkinter.font as tkfont
                name = self.cget('font') or ''
                st = self.cget('style') or self.winfo_class()
                if not name:
                    try:
                        name = ttk.Style(self).lookup(st, 'font') or ''
                    except Exception:
                        name = ''
                self._font = tkfont.Font(root=self, font=name or 'TkDefaultFont')
            return self._font.measure(s)
        except Exception:
            return len(s) * 8

    def _render(self, force=False):
        try:
            w = self.winfo_width()
        except Exception:
            return
        if w <= 1:
            return
        full = self._full or ''
        avail = w - 4
        if avail <= 4:
            return
        if full and self._measure(full) <= avail:
            out = full
        elif not full:
            out = ''
        else:
            lo, hi = 0, len(full)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if self._measure(full[:mid] + '\u2026') <= avail:
                    lo = mid
                else:
                    hi = mid - 1
            out = (full[:lo] + '\u2026') if lo > 0 else '\u2026'
        if out != self._shown or force:
            self._shown = out
            try:
                self.configure(text=out)
            except Exception:
                pass


class ScrollBody(ttk.Frame):
    """整页纵向滚动容器（v3.5.1）

    与 ScrollFrame 的区别：
      · inner 高度不足一屏时撑满视口，保证内部 weight 行正常拉伸
      · 内容超出视口时出现纵向滚动条，任何窗口尺寸都能把控件滚到
      · 滚轮绑定跳过 Text / Canvas / Combobox，避免抢它们的滚动
    """

    def __init__(self, master, bg=None, **kw):
        ttk.Frame.__init__(self, master, **kw)
        self.canvas = tk.Canvas(self, highlightthickness=0, bd=0, bg=bg or '#f4f6f9')
        self.vbar = ttk.Scrollbar(self, orient='vertical', command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self._on_yset)
        self.canvas.pack(side='left', fill='both', expand=True)
        self.inner = ttk.Frame(self.canvas)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor='nw')
        self._syncing = False
        self._last = None
        self._vbar_on = False
        try:
            self.inner.bind('<Configure>', self._sync, add='+')
            self.canvas.bind('<Configure>', self._on_canvas, add='+')
        except Exception:
            pass

    def set_bg(self, color):
        if color:
            try:
                self.canvas.configure(bg=color)
            except Exception:
                pass

    def refresh(self):
        """布局变化后重算 inner 尺寸与滚动区"""
        self._last = None
        self._sync()

    def _on_yset(self, first, last):
        # 滚动条常驻：动态 pack/unpack 会与 Tk 的几何计算打架，
        # 出现「滚动条停在旧位置」的残影，代价远大于省下的 20px
        try:
            self.vbar.set(first, last)
        except Exception:
            pass

    def _sync(self, _ev=None):
        """inner 高度 = max(视口高度, 内容自然高度)

        内容比视口矮时撑满视口（内部 weight 行才能拉伸），
        比视口高时按内容高度给，滚动条才有东西可滚。
        滚动条用 place 叠在右边缘：宽度足够就隐藏，避免右侧出现两条
        并排的滚动条；place 是相对定位，不会像 pack_forget 那样留下残影。
        """
        if self._syncing:
            return
        try:
            cw = self.canvas.winfo_width()
            ch = self.canvas.winfo_height()
        except Exception:
            return
        if cw <= 1 or ch <= 1:
            return
        try:
            req = self.inner.winfo_reqheight()
        except Exception:
            req = ch
        # 2px 迟滞，避免在临界高度上反复显隐
        want = req > ch + 2 if not self._vbar_on else req > ch - 2
        if want != self._vbar_on:
            self._vbar_on = want
            try:
                if want:
                    self.vbar.place(relx=1.0, rely=0.0, anchor='ne', relheight=1.0)
                else:
                    self.vbar.place_forget()
            except Exception:
                pass
        sbw = 0
        if self._vbar_on:
            try:
                sbw = self.vbar.winfo_reqwidth()
            except Exception:
                sbw = 16
        h = max(ch, req)
        key = (cw - sbw, h)
        if key != self._last:
            self._syncing = True
            self._last = key
            try:
                self.canvas.itemconfigure(self._win, width=max(50, cw - sbw), height=h)
            except Exception:
                pass
            self._syncing = False
        try:
            self.canvas.configure(scrollregion=self.canvas.bbox('all'))
        except Exception:
            pass

    def _on_canvas(self, ev):
        self._last = None
        self._sync()

    # ---------- 滚轮 ----------
    def bind_wheel(self):
        skip = ('Text', 'Canvas', 'Listbox', 'TCombobox', 'Combobox')

        def _wheel(ev):
            try:
                if ev.widget.winfo_class() in skip:
                    return None
            except Exception:
                pass
            delta = 0
            num = getattr(ev, 'num', None)
            if num == 4:
                delta = -1
            elif num == 5:
                delta = 1
            else:
                raw = getattr(ev, 'delta', 0) or 0
                if raw:
                    delta = -1 if raw > 0 else 1
            if delta:
                try:
                    self.canvas.yview_scroll(delta * 3, 'units')
                except Exception:
                    pass
            return 'break'

        def walk(w):
            for seq in ('<MouseWheel>', '<Button-4>', '<Button-5>'):
                try:
                    w.bind(seq, _wheel, add='+')
                except Exception:
                    pass
            for child in w.winfo_children():
                walk(child)

        try:
            walk(self.inner)
        except Exception:
            pass
        return True


class EnginePickerWindow:
    """解压引擎选择窗口

    · 列出自动检测到的 WinRAR / UnRAR / 7-Zip / Bandizip，点选即用
    · 也可以浏览本地 exe 手动指定（便携版放在任意目录都行）
    · 点「确定」后写入 config.json，下次启动自动记住上次的选择
    """

    def __init__(self, app):
        self.app = app
        self.root = app.root
        self.win = tk.Toplevel(self.root)
        self.win.title('选择解压引擎')
        try:
            self.win.transient(self.root)
        except Exception:
            pass
        try:
            app.set_window_icon(self.win)
        except Exception:
            pass
        try:
            screen_w = int(self.win.winfo_screenwidth())
            screen_h = int(self.win.winfo_screenheight())
        except Exception:
            screen_w, screen_h = 1366, 768
        win_w = min(760, max(560, screen_w - 120))
        win_h = min(540, max(430, screen_h - 160))
        self.win.geometry('%dx%d' % (win_w, win_h))
        self.win.minsize(min(520, win_w), min(400, win_h))

        self.mode_var = tk.StringVar(value='auto')
        self.path_var = tk.StringVar(value=str(app.settings.get('engine') or ''))
        self._detected = dict(app.engine.found)
        self._rows = {}

        self._build()
        self._init_mode()
        self._sync_mode()
        self.win.protocol('WM_DELETE_WINDOW', self._cancel)
        self.win.bind('<Escape>', lambda e: self._cancel())
        try:
            self.win.update_idletasks()
            x = self.root.winfo_rootx() + (self.root.winfo_width() - win_w) // 2
            y = self.root.winfo_rooty() + (self.root.winfo_height() - win_h) // 3
            self.win.geometry('+%d+%d' % (max(0, x), max(0, y)))
        except Exception:
            pass

    # ---------- 构建 ----------
    def _build(self):
        # 按钮栏先占位，保证任何屏幕下都可见
        bar = ttk.Frame(self.win, padding=(12, 8, 12, 12))
        bar.pack(side='bottom', fill='x')
        ttk.Button(bar, text='重新检测', command=self._redetect).pack(side='left')
        ttk.Button(bar, text='恢复自动检测', command=self._reset_auto).pack(side='left', padx=6)
        ttk.Button(bar, text='取消', command=self._cancel).pack(side='right', padx=4)
        ttk.Button(bar, text='确定', command=self._ok).pack(side='right', padx=4)

        wrap = ttk.Frame(self.win, padding=(12, 12, 12, 0))
        wrap.pack(side='top', fill='both', expand=True)

        lf = ttk.LabelFrame(wrap, text='自动检测到的引擎', padding=8)
        lf.pack(fill='x')
        ttk.Radiobutton(lf, text='自动检测', value='auto',
                        variable=self.mode_var, command=self._sync_mode).pack(anchor='w', pady=2)
        for key in ('winrar', 'unrar', '7zip', 'bandizip'):
            row = ttk.Frame(lf)
            row.pack(fill='x', pady=1)
            path = self._detected.get(key)
            rb = ttk.Radiobutton(row, text=ENGINE_LABELS[key], value=key,
                                 variable=self.mode_var, command=self._sync_mode)
            rb.pack(side='left')
            if not path:
                try:
                    rb.configure(state='disabled')
                except Exception:
                    pass
            ttk.Label(row, text=(path if path else '未检测到'), style='Hint.TLabel').pack(
                side='left', padx=8)
            self._rows[key] = rb

        lf2 = ttk.LabelFrame(wrap, text='手动指定可执行文件', padding=8)
        lf2.pack(fill='x', pady=(8, 0))
        ttk.Radiobutton(lf2, text='使用下面的路径', value='manual',
                        variable=self.mode_var, command=self._sync_mode).pack(anchor='w')
        prow = ttk.Frame(lf2)
        prow.pack(fill='x', pady=(4, 0))
        self.path_entry = ttk.Entry(prow, textvariable=self.path_var)
        self.path_entry.pack(side='left', fill='x', expand=True)
        ttk.Button(prow, text='浏览 exe...', command=self._browse).pack(side='left', padx=4)
        ttk.Button(prow, text='清空', command=lambda: self.path_var.set('')).pack(side='left')
        ttk.Label(lf2, text='支持 WinRAR.exe / UnRAR.exe / Rar.exe / 7z.exe / Bandizip.exe / bz.exe',
                  style='Hint.TLabel').pack(anchor='w', pady=(4, 0))

        lf3 = ttk.LabelFrame(wrap, text='检测说明', padding=8)
        lf3.pack(fill='both', expand=True, pady=(8, 0))
        self.info = tk.Text(lf3, height=7, wrap='word', relief='solid', borderwidth=1)
        self.info.pack(fill='both', expand=True)
        self._refresh_info()

    # ---------- 状态 ----------
    def _init_mode(self):
        manual = self.path_var.get().strip()
        if manual:
            self.mode_var.set('manual')
        else:
            self.mode_var.set('auto')

    def _sync_mode(self, *_a):
        state = 'normal' if self.mode_var.get() == 'manual' else 'disabled'
        try:
            self.path_entry.configure(state=state)
        except Exception:
            pass

    def _refresh_info(self):
        lines = []
        for key in ('winrar', 'unrar', '7zip', 'bandizip'):
            p = self._detected.get(key)
            lines.append('%-32s %s' % (ENGINE_LABELS[key] + ':', p or '未检测到'))
        lines.append('')
        order = self.app.engine.engine_order(None)
        lines.append('当前尝试顺序: ' + (' → '.join(ENGINE_LABELS.get(k, k) for k in order)
                                     if order else '（无可用引擎）'))
        lines.append('')
        lines.append('说明: 检测来源依次为 程序同目录（便携版）→ 常见安装目录 → 注册表 → 系统 PATH；')
        lines.append('      选择结果写入 config.json，下次启动自动记住。')
        try:
            self.info.configure(state='normal')
            self.info.delete('1.0', 'end')
            self.info.insert('end', '\n'.join(lines))
            self.info.configure(state='disabled')
        except Exception:
            pass

    # ---------- 交互 ----------
    def _browse(self):
        fp = filedialog.askopenfilename(
            title='选择解压引擎（WinRAR.exe / 7z.exe / Bandizip.exe / bz.exe ...）',
            filetypes=[('解压引擎', '*.exe'), ('所有文件', '*.*')])
        if fp:
            self.path_var.set(os.path.abspath(fp))
            self.mode_var.set('manual')
            self._sync_mode()

    def _redetect(self):
        self.app.engine.auto_detect()
        self._detected = dict(self.app.engine.found)
        for key, rb in self._rows.items():
            try:
                rb.configure(state='normal' if self._detected.get(key) else 'disabled')
            except Exception:
                pass
        self._refresh_info()
        self.app._refresh_engine_label()
        self.app._log('重新检测解压引擎:')
        self.app._log(self.app.engine.summary())

    def _reset_auto(self):
        self.mode_var.set('auto')
        self.path_var.set('')
        self._sync_mode()

    def _ok(self):
        mode = self.mode_var.get()
        try:
            if mode == 'manual':
                path = self.path_var.get().strip()
                if not path:
                    messagebox.showwarning('提示', '请先选择可执行文件，或改用自动检测。')
                    return
                desc = self.app.engine.apply_manual(path)
                self.app.settings.set('engine', os.path.abspath(path))
            elif mode in self._detected and self._detected.get(mode):
                desc = self.app.engine.apply_manual(self._detected[mode])
                self.app.settings.set('engine', os.path.abspath(self._detected[mode]))
            else:
                self.app.engine.manual = ''
                self.app.settings.set('engine', '')
                self.app.engine.auto_detect()
                desc = '已使用自动检测（不固定引擎路径）'
            self.app.settings.save()
            self.app.engine_var.set(str(self.app.settings.get('engine') or ''))
            self.app._refresh_engine_label()
            self.app._log('✓ ' + desc + '（已记住）')
            if self.app.settings.get('engine'):
                self.app._log('  路径: ' + str(self.app.settings.get('engine')))
        except AppError as e:
            messagebox.showerror('引擎无效', str(e))
            return
        except Exception as e:
            messagebox.showerror('引擎无效', str(e))
            return
        self._close()

    def _cancel(self):
        self._close()

    def _close(self):
        try:
            self.app.engine_picker = None
            self.win.destroy()
        except Exception:
            pass


# ============================================================
#  八、错误码 FAQ
# ============================================================
ERROR_FAQ_TEXT = r"""【错误码速查】
[ERR_ENGINE_NOT_FOUND]      未找到解压引擎（点"选择引擎..."指定 WinRAR / 7-Zip / Bandizip）
[ERR_ENGINE_INVALID]        引擎文件无效（需 WinRAR.exe / UnRAR.exe / Rar.exe / 7z.exe / Bandizip.exe / bz.exe）
[ERR_EXTRACT_TIMEOUT]       解压超时（文件过大或磁盘过慢）
[ERR_EXTRACT_FAILED]        解压失败（见日志尾部引擎输出）
[ERR_EXTRACT_NO_OUTPUT]     未产出文件（多为密码错误或文件损坏）
[ERR_PASSWORD_WRONG]        密码错误
[ERR_PASSWORD_ENCRYPTED]    压缩包已加密但未提供正确密码
[ERR_FILE_NOT_FOUND]        文件不存在（路径被移动/删除）
[ERR_FILE_FORMAT_UNKNOWN]   不是受支持的压缩格式
[ERR_FILE_LOCKED]           文件被占用（被其他程序打开）
[ERR_PERMISSION_DENIED]     权限不足（目录只读或需管理员）
[ERR_MEMORY]                内存不足或数据异常
[ERR_PROCESS_START_FAILED]  无法启动解压程序
[ERR_CANCELLED]             用户取消操作

【诊断流程】
1. 未找到引擎 → 安装 WinRAR / 7-Zip / Bandizip 任一种，或点"选择引擎..."手动指定
2. 文件名/路径显示乱码或不存在 → 检查路径是否含特殊字符，重选文件
3. 报 ERR_EXTRACT_FAILED / NO_OUTPUT →
   a) 确认该层填了正确密码（每层密码独立记忆）
   b) 打开产物目录用 WinRAR 手动解压，验证文件是否完整
   c) 若手动也不行 → 文件确实损坏
4. 报 FILE_LOCKED → 关闭占用该文件的程序后重试
5. 报 PERMISSION_DENIED → 输出到可写目录，或以管理员运行

【快捷键】
Ctrl+O    打开文件
Ctrl+,    打开设置（主题 / 字体 / 背景图）
Ctrl+Q    退出程序
Enter     开始解压
Esc       取消解压

【常见问题 FAQ】
Q1 为什么第二层报"文件损坏"？
   早期版本会误判解压完成、把半成品传给下一层。v2.6 起会等待
   WinRAR 进程真正退出；请确认第一层产物文件夹里的文件大小正常。

Q2 密码是怎么记忆的？
   每层密码独立保存；任务开始即记忆所有已填密码（含未执行步骤）。
   存储于 %APPDATA%\MultiExtract\passwords.json，Windows 上用
   DPAPI 加密，其他系统降级 base64 混淆。

Q3 如何取消正在解压的任务？
   点「取消(Esc)」按钮或按 Esc 键。取消立即生效：程序会马上结束正在运行的
   解压引擎（WinRAR / 7-Zip / Bandizip 及其子进程），不再进入下一层，并显示
   已完成的层数。如果任务管理器里还残留引擎进程，说明系统限制了结束操作
   （权限不足），手动结束一下即可。

Q4 进度条显示的是什么？
   文件级进度条显示当前层解压的实时进度（基于输出文件大小增长）。
   命令行引擎可显示精确百分比，GUI 模式为估算值。

【v3.3 新增 FAQ】
Q5 怎么换主题 / 换背景图？
   点"设置"(Ctrl+,) → 主题模式：内置浅色、深色、护眼绿、暖阳橙、海洋蓝、紫夜；
   也可以"选择图片..."上传自己的图片（PNG/GIF 免依赖，JPG/BMP/WebP 需 Pillow），
   显示方式支持铺满 / 顶部横幅 / 完整显示 / 平铺，还能压暗背景、让配色跟随图片。

Q6 界面字体太小 / 想换字体？
   设置 → 字体：界面字体与日志字体可分别选择系统已安装的任意字体、字号并加粗，
   改动实时预览，点"确定"后写入 config.json。

Q7 只有 7-Zip 或 Bandizip，没有 WinRAR 能用吗？
   可以。程序会自动检测 WinRAR / 7-Zip / Bandizip（含注册表与 PATH），
   任装一种即可；也可在"设置 → 解压引擎"里指定首选引擎或手动指定 exe。
   某个引擎失败时会自动换下一个引擎重试。

Q10 为什么一直显示"等待解压完成"？
   图形界面引擎（WinRAR -ibck / Bandizip GUI）没有标准输出，程序改为实时监测：
   等待本次启动的进程成功退出，并确认有文件产出后，才进入下一层。
   大文件或慢速磁盘上可能需要更长的时间。
   日志每 30 秒会打印一次等待状态。等不下去就点「取消」。

Q9 「整理最终输出」是做什么的？
   勾选后（默认开），多层解压全部完成后程序会：
     · 把最终目录（如 xxx_解压3）里的文件夹全部提到它的上一级目录，
       也就是把结果从 "输出目录/xxx_解压3/某文件夹" 变成 "输出目录/某文件夹"；
     · 删除最终目录里的 jpg / jpeg 图片；
     · 若最终目录已经空了，连它一起删掉（"解压3" 不再存在）。
   想放到别处，就在主窗口「最终输出到」里选个目录，留空则用当前输出目录。
   安全规则同 Q8：任务被取消或出错时不动任何文件；重名文件夹会自动加 (1) 后缀。

Q8 解压完成后中间层文件夹怎么没了？
   主窗口默认勾选「解压完成后只保留最终解压文件夹」：多层解压会依次产生
   xxx_解压1、xxx_解压2 … 等中间目录，任务完整结束后程序会自动删除这些
   中间层，只留下最后那一层的结果（弹窗里给出的就是最终目录）。
   安全规则：任务被取消或出错时一律保留全部目录便于排查；
   只会删除本次任务在输出目录下新建的层目录，绝不会误删别的文件夹。
   不想用这个行为，取消勾选即可（选择会被记住，下次启动照旧）。
"""

# ============================================================
#  网络磁盘 / 路径工具（v3.3.2 新增）
# ============================================================
def is_network_path(path):
    """判断路径是否位于网络磁盘（UNC 或映射盘符）"""
    try:
        p = str(path)
    except Exception:
        return False
    if p.startswith('\\\\') or p.startswith('//'):
        return True
    if os.name == 'nt' and len(p) >= 2 and p[1] == ':':
        try:
            import ctypes
            drive = p[:2] + '\\'
            # DRIVE_REMOTE = 4
            return ctypes.windll.kernel32.GetDriveTypeW(drive) == 4
        except Exception:
            return False
    return False


def self_dir():
    """程序所在目录（打包后是 exe 所在目录，否则是脚本目录）"""
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).parent
    try:
        return Path(__file__).resolve().parent
    except Exception:
        return Path(os.getcwd())


def pick_work_dir(hint=''):
    """挑一个用于写日志的目录

    网络磁盘上的目录可能不可写（权限 / 只读共享），此时退回到
    %%LOCALAPPDATA%%\MultiExtract，保证日志一定能落盘。
    """
    cands = []
    if hint:
        cands.append(Path(hint))
    cands.append(self_dir())
    cands.append(Path(os.getcwd()))
    try:
        cands.append(app_data_dir())
    except Exception:
        pass
    for c in cands:
        try:
            c.mkdir(parents=True, exist_ok=True)
            probe = c / '.mx_write_test'
            probe.write_text('x', encoding='utf-8')
            probe.unlink()
            return c
        except Exception:
            continue
    return Path(os.getcwd())


# ============================================================
#  十、启动保护 / 崩溃日志（v3.3.1 新增）
# ============================================================
def log_dir():
    """日志目录：%APPDATA%\MultiExtract\logs"""
    d = app_data_dir() / 'logs'
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    return d


def write_crash_log(exc_text, extra=''):
    """把崩溃信息写到固定文件，windowed（无控制台）模式下也能事后排查

    优先写在程序所在目录（网络磁盘也能直接看到）；
    目录不可写时自动退回 %%LOCALAPPDATA%%\MultiExtract。
    """
    try:
        path = pick_work_dir() / 'crash.log'
        with open(path, 'a', encoding='utf-8', errors='replace') as f:
            f.write('=' * 60 + '\n')
            f.write(time.strftime('%Y-%m-%d %H:%M:%S') + '\n')
            f.write('version : %s\n' % APP_VERSION)
            f.write('frozen  : %s\n' % getattr(sys, 'frozen', False))
            f.write('exe     : %s\n' % sys.executable)
            f.write('cwd     : %s\n' % os.getcwd())
            f.write('python  : %s\n' % sys.version.replace('\n', ' '))
            try:
                f.write('netpath : %s\n' % is_network_path(self_dir()))
            except Exception:
                pass
            if extra:
                f.write('extra   : %s\n' % extra)
            f.write('-' * 60 + '\n')
            f.write(exc_text)
            if not exc_text.endswith('\n'):
                f.write('\n')
        return str(path)
    except Exception:
        return None


def show_fatal(title, message):
    """尽量把错误显示出来：先弹窗，失败再尝试控制台"""
    try:
        import tkinter as _tk
        from tkinter import messagebox as _mb
        r = _tk.Tk()
        r.withdraw()
        _mb.showerror(title, message)
        r.destroy()
        return True
    except Exception:
        pass
    try:
        sys.stderr.write('\n[FATAL] %s\n%s\n' % (title, message))
        sys.stderr.flush()
    except Exception:
        pass
    return False


def diagnose_environment():
    """检查运行环境，返回问题列表（用于启动自检 / 排错）"""
    problems = []
    try:
        import tkinter  # noqa: F401
    except Exception as e:
        problems.append('tkinter 无法导入: %s' % e)
    else:
        try:
            import tkinter as _tk
            r = _tk.Tk()
            r.withdraw()
            r.update_idletasks()
            r.destroy()
        except Exception as e:
            problems.append('无法创建窗口（Tcl/Tk 运行库缺失或损坏）: %s' % e)
    if getattr(sys, 'frozen', False):
        base = getattr(sys, '_MEIPASS', None)
        if base:
            tcl_root = os.path.join(base, 'tcl')
            if not os.path.isdir(tcl_root):
                problems.append('打包资源缺失: %s 目录不在 _MEIPASS 中' % tcl_root)
            else:
                try:
                    subs = os.listdir(tcl_root)
                except Exception:
                    subs = []
                has_init = any(
                    os.path.isfile(os.path.join(tcl_root, s, 'init.tcl')) for s in subs)
                has_tk = any(
                    os.path.isfile(os.path.join(tcl_root, s, 'tk.tcl')) for s in subs)
                if not has_init:
                    problems.append('打包资源缺失: tcl/init.tcl（tcl 子目录=%s）' % (subs or '空'))
                if not has_tk:
                    problems.append('打包资源缺失: tk/tk.tcl（tcl 子目录=%s）' % (subs or '空'))
    return problems


def _write_startup_probe():
    """启动探针：记录每次启动，便于判断到底有没有跑起来"""
    try:
        path = pick_work_dir() / 'startup.log'
        with open(path, 'a', encoding='utf-8', errors='replace') as f:
            f.write('%s  start  frozen=%s  exe=%s\n'
                    % (time.strftime('%Y-%m-%d %H:%M:%S'),
                       getattr(sys, 'frozen', False), sys.executable))
    except Exception:
        pass


# ============================================================
#  十一、主界面
# ============================================================
class MainApp:
    def __init__(self, initial=None):
        self.settings = Settings()
        self.passwords = PasswordKeeper()
        self.engine = EngineManager(pref=self.settings.get('engine_pref', 'auto'),
                                    manual_path=str(self.settings.get('engine') or ''))
        self.busy = False
        self.cancel_event = threading.Event()
        self._disk_lines = []
        self._resize_job = None
        self._last_size = (0, 0)
        self.settings_window = None
        self.engine_picker = None

        self.logq = queue.Queue()
        self.done_ev = threading.Event()
        self.result = None

        try:
            from tkinterdnd2 import TkinterDnD, DND_FILES
            self.root = TkinterDnD.Tk()
            self._dnd_tag = DND_FILES
        except Exception:
            self.root = tk.Tk()
            self._dnd_tag = None

        self.root.title(APP_TITLE)
        geo = str(self.settings.get('window_geometry') or '')
        if not re.match(r'^\d+x\d+([+-]\d+[+-]\d+)?$', geo):
            geo = '1060x950'
        self.root.geometry(geo)
        self.root.minsize(940, 780)
        self.root.option_add('*Font', ('Microsoft YaHei UI', 10))

        # 外观管理器（主题 / 字体 / 背景图）；必须在建控件前初始化
        self.appearance = Appearance(self.root, self.settings)
        self.set_window_icon(self.root)

        self._build_ui()
        self._setup_dnd()
        self._setup_shortcuts()
        self._apply_appearance(force=True)
        self._load_engine_cfg()
        self.root.bind('<Configure>', self._on_root_configure)
        self.root.protocol('WM_DELETE_WINDOW', self._on_close)

        if initial and os.path.isfile(initial):
            self._load_file(os.path.abspath(initial))

        self._log('解压引擎:')
        self._log(self.engine.summary())
        self._log('提示: 点"设置"(Ctrl+,) 可切换主题、上传自定义背景图、调整字体。')
        try:
            if is_network_path(self_dir()):
                self._log('运行位置: 网络磁盘')
        except Exception:
            pass
        if not self.engine.available:
            self._log('提示: 未检测到解压引擎，可安装 WinRAR / 7-Zip / Bandizip 任一种，')
            self._log('      或点"选择引擎..."手动指定可执行文件。')

        if not self.engine.available:
            self.root.after(600, lambda: messagebox.showwarning(
                '未找到解压引擎',
                '未检测到 WinRAR / 7-Zip / Bandizip。\n\n'
                '请安装其中任意一种，或点击"选择引擎..."手动指定可执行文件。'))

        self._ensure_pump()

    def _setup_shortcuts(self):
        self.root.bind('<Control-o>', lambda e: self._browse_file())
        self.root.bind('<Control-q>', lambda e: self._on_close())
        self.root.bind('<Control-comma>', lambda e: self.open_settings('theme'))
        self.root.bind('<F1>', lambda e: self._show_error_help())
        self.root.bind('<Escape>', lambda e: self._cancel() if self.busy else None)
        self.root.bind('<Return>', lambda e: self._start())

    # ---------------- 引擎配置 ----------------
    def _load_engine_cfg(self):
        """启动时套用 config.json 中的引擎设置"""
        pref = str(self.settings.get('engine_pref') or 'auto')
        self.engine.set_pref(pref)
        try:
            self.pref_var.set(ENGINE_PREF_LABELS.get(pref, ENGINE_PREF_LABELS['auto']))
        except Exception:
            pass
        manual = str(self.settings.get('engine') or '')
        if manual and os.path.isfile(manual):
            try:
                self.engine.apply_manual(manual)
                self.engine_var.set(manual)
                self._log('已载入上次选择的引擎: ' + os.path.basename(manual))
            except Exception:
                pass
        self._refresh_engine_label()

    def _save_engine_cfg(self, path):
        self.settings.set('engine', path or '')
        self.settings.save()

    def _refresh_engine_label(self):
        try:
            self.engine_state.set(self.engine.summary_line())
        except Exception:
            pass

    def _on_engine_pref_change(self, *_a):
        pref = next((k for k, v in ENGINE_PREFS if v == self.pref_var.get()), 'auto')
        self.engine.set_pref(pref)
        self.settings.set('engine_pref', pref)
        self.settings.save()
        self._refresh_engine_label()
        self._log('首选引擎已切换为: ' + ENGINE_PREF_LABELS.get(pref, pref))
        order = self.engine.engine_order(None)
        if order:
            self._log('  实际尝试顺序: ' + ' → '.join(ENGINE_LABELS.get(k, k) for k in order))

    def open_engine_picker(self):
        """打开「选择解压引擎」窗口：列出检测到的引擎，点选即用并记住路径"""
        if getattr(self, 'engine_picker', None) is not None:
            try:
                self.engine_picker.win.deiconify()
                self.engine_picker.win.lift()
                self.engine_picker.win.focus_force()
                return
            except Exception:
                self.engine_picker = None
        try:
            self.engine_picker = EnginePickerWindow(self)
        except Exception:
            self.engine_picker = None
            self._log('打开引擎选择窗口失败，改用文件对话框:')
            self._log(traceback.format_exc())
            self._choose_engine()

    def _copy_file_cancellable(self, src, dst, chunk=4 * 1024 * 1024):
        """分块复制大文件：随时可取消，避免出现点了取消却还在拷盘的情况"""
        try:
            fi = open(src, 'rb')
            fo = open(dst, 'wb')
        except PermissionError:
            raise AppError(ErrorCode.PERMISSION_DENIED, dst)
        try:
            while True:
                if self.cancel_event.is_set():
                    raise AppError(ErrorCode.CANCELLED)
                data = fi.read(chunk)
                if not data:
                    break
                fo.write(data)
        except AppError:
            fo.close()
            fi.close()
            try:
                os.remove(dst)
            except Exception:
                pass
            raise
        finally:
            try:
                fi.close()
            except Exception:
                pass
            try:
                fo.close()
            except Exception:
                pass
        try:
            shutil.copystat(src, dst)
        except Exception:
            pass
        return dst

    def _on_organize_change(self):
        """是否整理最终输出（记忆到 config.json）"""
        val = bool(self.organize_var.get())
        self.settings.set('organize_final', val)
        self.settings.save()
        self._log('已%s: 整理最终输出' % ('开启' if val else '关闭'))

    def _on_final_out_change(self, _ev=None):
        path = self.final_out_var.get().strip()
        self.settings.set('final_outdir', path)
        self.settings.save()
        self._log('最终输出位置: %s' % (path if path else '输出目录'))

    def _browse_final_out(self):
        d = filedialog.askdirectory(title='选择最终输出目录')
        if d:
            self.final_out_var.set(os.path.abspath(d))
            self._on_final_out_change()

    def _clear_final_out(self):
        self.final_out_var.set('')
        self._on_final_out_change()

    def _organize_final_output(self, final_dir, outdir, res=None):
        """整理最终输出

        把最终目录（如 xxx_解压3）里的文件夹全部提到它的上一级目录，
        然后删除该目录里的 jpg/jpeg 图片；若最终目录已空则一并删除。
        目标位置可用主窗口「最终输出到」指定，留空则用解压目录
        （即 xxx_解压3 的上级目录）。

        例：  输出根/xxx_解压3/{真正的文件夹, 广告.jpg}
           →  输出根/真正的文件夹          （jpg 与空的 xxx_解压3 一起删除）
        """
        try:
            if not bool(self.organize_var.get()):
                return final_dir
        except Exception:
            return final_dir
        if res and (res.get('cancelled') or res.get('error')):
            return final_dir          # 任务没完整完成，不动任何东西
        src = os.path.abspath(final_dir)
        if not final_dir or not os.path.isdir(src):
            return final_dir

        try:
            target_root = self.final_out_var.get().strip()
        except Exception:
            target_root = ''
        target_root = os.path.abspath(target_root) if target_root else os.path.abspath(outdir)
        if target_root == src:
            self._log('  最终输出位置与最终目录相同，已改用其上级目录')
            target_root = os.path.dirname(src)
        try:
            os.makedirs(target_root, exist_ok=True)
        except Exception as e:
            self._log('  整理最终输出失败（无法创建 %s）: %s' % (target_root, e))
            return final_dir

        # 1) 把最终目录里的文件夹提到上一层
        moved = []
        try:
            names = sorted(os.listdir(src))
        except Exception:
            return final_dir
        for name in names:
            if self.cancel_event.is_set():
                self._log('  已取消，停止整理最终输出。')
                break
            path = os.path.join(src, name)
            if not os.path.isdir(path):
                continue
            dest = unique_dirpath(target_root, name)
            try:
                shutil.move(path, dest)
                moved.append(dest)
            except Exception as e:
                self._log('  移动失败: %s（%s）' % (name, e))
        if moved:
            self._log('  已把最终结果提到上一层: %s' % target_root)
            for dest in moved:
                self._log('    → ' + os.path.basename(dest))

        # 2) 处理 jpg / jpeg 图片
        # 改动(FIX-C3)：原实现直接 os.remove 所有 .jpg/.jpeg —— 若压缩包内容
        # 本身是照片集（解压工具最常见的场景），用户数据会被静默销毁，
        # 且代码无法区分"广告图"和"用户照片"。
        # 改为移入 _待确认图片_ 子目录（不删除），由用户自行决定去留。
        moved_imgs = []
        img_dir = os.path.join(src, '_待确认图片_')
        for name in sorted(os.listdir(src)):
            path = os.path.join(src, name)
            if os.path.isfile(path) and Path(path).suffix.lower() in ('.jpg', '.jpeg'):
                try:
                    os.makedirs(img_dir, exist_ok=True)
                    shutil.move(path, os.path.join(img_dir, name))
                    moved_imgs.append(name)
                except Exception as e:
                    self._log('  移动图片失败: %s（%s）' % (name, e))
        if moved_imgs:
            self._log('  图片已移入 %s（未删除，请自行确认）: %s'
                      % (os.path.basename(img_dir), ', '.join(moved_imgs)))

        # 3) 最终目录空了就删掉
        try:
            left = os.listdir(src)
        except Exception:
            left = None
        if left == []:
            try:
                os.rmdir(src)
                self._log('  已删除空目录: ' + os.path.basename(src))
            except Exception as e:
                self._log('  删除空目录失败: %s' % e)
        elif left:
            self._log('  最终目录仍有内容，保留: ' + os.path.basename(src))

        if len(moved) == 1:
            return moved[0]
        if moved:
            return target_root
        if left == []:
            return target_root        # 原目录已删掉，改为指向目标位置
        return src

    def _on_keep_final_change(self):
        """是否在完成后清理中间层（记忆到 config.json）"""
        val = bool(self.keep_final_var.get())
        self.settings.set('keep_final_only', val)
        self.settings.save()
        if val:
            self._log('已开启: 解压完成后只保留最终解压文件夹（中间层会被删除，已记住）')
        else:
            self._log('已关闭: 解压完成后保留全部层文件夹（已记住）')

    def _cleanup_layers(self, layers, res, outdir):
        """解压完成后只保留最终文件夹，删除本次产生的中间层

        安全策略：
          · 只在勾选「只保留最终解压文件夹」时执行
          · 任务被取消 / 出错时一律保留全部产物，方便排查
          · 只删除本次任务在输出目录下新建的层目录，绝不删除最终目录，
            也绝不删除最终目录的上级目录
        """
        try:
            if not bool(self.keep_final_var.get()):
                return
        except Exception:
            return
        if len(layers) < 2:
            return
        if res.get('cancelled') or res.get('error'):
            self._log('  任务未完整完成 → 保留全部中间层文件夹（便于排查）。')
            return
        try:
            out_abs = os.path.abspath(outdir)
            final_abs = os.path.abspath(layers[-1])
        except Exception:
            return
        if not os.path.isdir(final_abs):
            return

        removed, skipped = [], []
        for d in layers[:-1]:
            if self.cancel_event.is_set():
                self._log('  已取消，停止清理中间层。')
                break
            try:
                d_abs = os.path.abspath(d)
            except Exception:
                continue
            if d_abs == final_abs or not os.path.isdir(d_abs):
                continue
            # 安全检查 1：必须位于本次输出目录内
            try:
                if os.path.commonpath([d_abs, out_abs]) != out_abs:
                    skipped.append(d_abs)
                    continue
            except Exception:
                skipped.append(d_abs)
                continue
            # 安全检查 2：不能是最终目录的上级目录
            try:
                if os.path.commonpath([d_abs, final_abs]) == d_abs:
                    skipped.append(d_abs)
                    continue
            except Exception:
                pass
            try:
                shutil.rmtree(d_abs)
                removed.append(d_abs)
            except Exception as e:
                self._log('  中间层删除失败: %s（%s）' % (os.path.basename(d_abs), e))

        if removed:
            self._log('  已删除中间层（只保留最终文件夹）:')
            for d in removed:
                self._log('    ✗ ' + os.path.basename(d))
            self._log('    保留: ' + os.path.basename(final_abs))
        if skipped:
            self._log('  以下目录未删除（未通过安全校验）: ' +
                      ', '.join(os.path.basename(x) for x in skipped))

    def _on_layers_change(self, *_a):
        """连续解压次数：下拉选择 + 自动记忆"""
        try:
            n = int(self.cnt.get())
        except Exception:
            n = 1
        n = max(1, min(LAYER_MAX, n))
        try:
            if int(self.cnt.get()) != n:
                self.cnt.set(n)
        except Exception:
            self.cnt.set(n)
        self.settings.set('layers', n)
        self.settings.save()
        self._rebuild_steps()
        self._log('解压层数已设为 %d 层（已记住）' % n)

    # ---------------- 外观：主题 / 字体 / 背景图 ----------------
    def set_window_icon(self, win):
        """设置窗口 / 任务栏图标（内嵌 ico，单文件 exe 也能显示）"""
        if app_icon_mod is None:
            return False
        try:
            return app_icon_mod.apply_window_icon(win)
        except Exception:
            return False

    def preview_settings(self, draft):
        """设置窗口的实时预览：只改内存，不落盘"""
        self.appearance.draft = dict(draft) if draft is not None else None
        self._apply_appearance()

    def commit_settings(self, draft, quiet=False):
        """确定 / 应用 / 自动记忆：写入 config.json 并立即生效"""
        draft = dict(draft or {})
        # 只有引擎相关项变化时才重新探测（避免拖动滑块时反复扫描磁盘）
        engine_changed = any(str(self.settings.get(k) or '') != str(draft.get(k) or '')
                             for k in ('engine', 'engine_pref'))
        self.settings.update(draft)
        self.settings.save()
        self.appearance.draft = None
        if engine_changed:
            self.engine.set_pref(str(self.settings.get('engine_pref') or 'auto'))
            manual = str(self.settings.get('engine') or '')
            try:
                if manual and os.path.isfile(manual):
                    self.engine.apply_manual(manual)
                elif not manual:
                    self.engine.manual = ''
                    self.engine.auto_detect()
            except Exception:
                pass
        self._apply_appearance()
        if not quiet:
            self._log('设置已保存: %s' % self.settings.path)

    def open_settings(self, tab=None):
        """打开设置窗口；tab 可指定定位到 theme / font / engine / about 页

        主窗口的「主题」按钮 → open_settings('theme')
        引擎区的「设置...」按钮 → open_settings('engine')
        """
        if self.settings_window is not None:
            try:
                self.settings_window.win.deiconify()
                self.settings_window.win.lift()
                self.settings_window.win.focus_force()
                if tab:
                    self.settings_window.select_tab(tab)
                return
            except Exception:
                self.settings_window = None
        try:
            self.settings_window = SettingsWindow(self, tab=tab)
        except Exception:
            self.settings_window = None
            self._log('打开设置窗口失败:')
            self._log(traceback.format_exc())

    def _apply_appearance(self, force=False):
        """把当前主题 / 字体 / 背景图应用到全部控件"""
        ap = self.appearance
        ap.apply_theme()
        pal = ap.palette()
        # 日志文本框（经典 Tk 控件，需要单独上色）
        try:
            self.txt.configure(bg=pal['log_bg'], fg=pal['log_fg'],
                               insertbackground=pal['fg'],
                               selectbackground=pal['select_bg'],
                               selectforeground=pal['select_fg'],
                               font=ap.log_font())
        except Exception:
            pass
        # 背景图 + 卡片留白
        self._relayout_background(force=force)
        # 其它显式着色的控件
        try:
            self.engine_state_label.configure(foreground=pal['accent'])
        except Exception:
            pass
        # 滚动画布与主题同色（否则会露出一块白底）
        try:
            if getattr(self, '_body_scroll', None) is not None:
                self._body_scroll.set_bg(self._theme_bg())
            if getattr(self, '_steps_host', None) is not None:
                self._steps_host.canvas.configure(bg=self._theme_bg())
        except Exception:
            pass
        self._refresh_engine_label()

    def _relayout_background(self, force=False):
        if getattr(self, 'top', None) is None:
            return   # 布局正在重建，略过背景重排
        ap = self.appearance
        w = self.root.winfo_width()
        h = self.root.winfo_height()
        if w <= 1 or h <= 1:                      # 窗口还没映射，用初始尺寸估算
            w, h = 1060, 950
        banner = ap.draw_background(w, h, force=force)
        try:
            if banner:
                self.top.pack_configure(padx=12, pady=(banner + 10, 12))
            else:
                self.top.pack_configure(padx=12, pady=12)
        except Exception:
            pass

    def _on_root_configure(self, ev):
        try:
            if ev.widget is not self.root:
                return
        except Exception:
            return
        if (ev.width, ev.height) == self._last_size:
            return
        self._last_size = (ev.width, ev.height)
        if self._resize_job:
            try:
                self.root.after_cancel(self._resize_job)
            except Exception:
                pass
        self._resize_job = self.root.after(180, lambda: self._relayout_background())

    def _on_close(self):
        try:
            self.settings.set('window_geometry', self.root.geometry())
            self.settings.save()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    # ==================== UI 布局层 v3.5（双模式） ====================
    def _init_ui_vars_once(self):
        """所有 tk Var 只创建一次。

        布局切换时只销毁 / 重建控件外壳，Var 始终保持同一对象，
        这样后台线程持有的引用不会失效。
        """
        if getattr(self, '_ui_vars_ready', False):
            return
        self._ui_vars_ready = True

        # 引擎
        self.engine_var = tk.StringVar()
        self.pref_var = tk.StringVar(value=ENGINE_PREF_LABELS['auto'])
        self.engine_state = tk.StringVar(value='')

        # 文件 / 目录
        self.file_var = tk.StringVar()
        self.outdir_var = tk.StringVar()
        self.outdir_hint = tk.StringVar(value='当前：默认')
        self.final_out_var = tk.StringVar(value=str(self.settings.get('final_outdir') or ''))

        # 层数
        try:
            _saved_layers = int(self.settings.get('layers') or 1)
        except Exception:
            _saved_layers = 1
        self.cnt = tk.IntVar(value=max(1, min(LAYER_MAX, _saved_layers)))

        # 清理策略
        self.keep_final_var = tk.BooleanVar(value=bool(self.settings.get('keep_final_only')))
        self.organize_var = tk.BooleanVar(value=bool(self.settings.get('organize_final')))

        # 双轨进度
        self.progress_var = tk.DoubleVar(value=0)
        self.progress_label = tk.StringVar(value='就绪')
        self.file_progress_var = tk.DoubleVar(value=0)
        self.file_progress_label = tk.StringVar(value='')

        # 布局模式
        try:
            _mode = str(self.settings.get('ui_layout_mode') or 'workbench')
        except Exception:
            _mode = 'workbench'
        if _mode not in ('workbench', 'compact'):
            _mode = 'workbench'
        self.layout_mode = _mode

        # 迷你舱抽屉状态（两个抽屉默认都收起）
        self._drawer_pw_open = False
        self._drawer_log_open = False

        # 每层输入的 Var 池：按层号缓存，切换布局时复用同一对象，
        # 避免后台线程持有的引用失效。
        self._row_vars = {}

    def _dpi_factor(self):
        """当前 DPI 相对 100% 的缩放倍数（100%→1.0，125%→1.25 …）

        Tk 的字体按 DPI 放大，但 geometry 给的是物理像素，
        所以默认窗口尺寸必须一起放大，否则高 DPI 下内容会撑爆窗口。
        """
        try:
            sc = float(self.root.tk.call('tk', 'scaling'))
        except Exception:
            return 1.0
        f = sc / (96.0 / 72.0)
        return max(1.0, min(2.5, round(f, 2)))

    def _apply_mode_geometry(self):
        """按当前布局模式设定窗口初始尺寸与最小尺寸（随 DPI 补偿）。"""
        k = self._dpi_factor()
        if self.layout_mode == 'compact':
            w, h = int(430 * k), int((660 if self._drawer_open_any() else 380) * k)
            minw, minh = int(392 * k), int(300 * k)
        else:
            w, h = int(1120 * k), int(760 * k)
            # 允许缩得比较小：内容会切成上下堆叠并整页滚动，
            # 不再靠「禁止缩小」来保功能
            minw, minh = int(720 * k), int(520 * k)

        # 别超过屏幕可用范围
        try:
            sw = self.root.winfo_screenwidth() - 60
            sh = self.root.winfo_screenheight() - 90
            w, h = min(w, sw), min(h, sh)
            minw, minh = min(minw, sw), min(minh, sh)
        except Exception:
            pass
        try:
            self.root.minsize(minw, minh)
        except Exception:
            pass

        geo = str(self.settings.get('window_geometry_%s' % self.layout_mode) or '')
        valid = bool(re.match(r'^\d+x\d+([+-]\d+)?([+-]\d+)?$', geo))
        if valid:
            # 过滤无效尺寸（如 1x1），避免窗口被压成一条线
            try:
                _gw = int(geo.split('x')[0])
                _gh = int(geo.split('x')[1].split('+')[0].split('-')[0])
                if _gw < 320 or _gh < 260:
                    valid = False
            except Exception:
                valid = False
        if not valid:
            geo = '%dx%d' % (w, h)
        self.root.geometry(geo)

    def _drawer_open_any(self):
        return bool(getattr(self, '_drawer_pw_open', False) or
                    getattr(self, '_drawer_log_open', False))

    def _mode_toggle_text(self):
        if self.layout_mode == 'compact':
            return '\U0001F5A5\uFE0F \u5C55\u5F00\u53CC\u680F\u5DE5\u4F5C\u53F0'
        return '\U0001F5D7 \u5207\u5230\u8FF7\u4F60\u60AC\u6D6E\u8231'

    # ---------------- 布局调度 ----------------
    def _build_ui(self):
        """构建界面外壳。

        bg_canvas 只建一次（Appearance 已绑定它），
        之后每次切换模式只销毁并重建 self.top。
        """
        if getattr(self, 'bg_canvas', None) is None:
            self.bg_canvas = tk.Canvas(self.root, highlightthickness=0, bd=0)
            self.bg_canvas.place(x=0, y=0, relwidth=1, relheight=1)
            self.appearance.attach_canvas(self.bg_canvas)

        self._init_ui_vars_once()

        # 销毁旧外壳前先把日志文本缓存下来
        self._log_buffer = ''
        try:
            if getattr(self, 'txt', None) is not None:
                self._log_buffer = self.txt.get('1.0', 'end-1c')
        except Exception:
            self._log_buffer = ''
        if getattr(self, 'top', None) is not None:
            try:
                self.top.destroy()
            except Exception:
                pass
            self.top = None
        # 旧布局导致抽屉控件已销毁，清空引用避免野指针
        self._drawer_pw = None
        self._drawer_log = None
        self._body_scroll = None
        self._steps_host = None
        self._header_narrow = None
        self._fa = None
        self._exit_btn = None
        self._fa_narrow = None

        if self.layout_mode == 'compact':
            self._build_compact()
        else:
            self._build_workbench()

        self._apply_mode_geometry()
        self._refresh_engine_label()
        # 布局重建不会影响日志泵，但断链时这里顺手复活一次
        self._ensure_pump()
    # ---------------- 共用小部件 ----------------
    def _mk_log_text(self, master, height=None, wrap_frame=True, title=None):
        """创建（或复用）日志 Text 控件。

        重建布局时把旧 Text 里的内容迁到新 Text，
        保证 _log() 写入的内容不会因为切换布局而丢失。
        Text 的自然宽度固定给 20 字符：tk.Text 默认 80 字符会把整窗
        的自然宽度顶到屏幕外，窗口就不可能缩小。
        """
        old = getattr(self, 'txt', None)
        if wrap_frame:
            _t = title or '04 / \u5F15\u64CE\u6D41\u5F0F\u8F93\u51FA\u4E0E\u8BCA\u65AD\u7EC8\u7AEF\u65E5\u5FD7'
            fl = ttk.LabelFrame(master, text=_t, padding=6)
        else:
            # 上游容器本身就是 LabelFrame，不再嵌套
            fl = master
        body = ttk.Frame(fl)
        body.pack(fill='both', expand=True)
        kw = {'width': 20}
        if height is not None:
            kw['height'] = height
        txt = tk.Text(body, state='disabled', font=self.appearance.log_font(),
                      wrap='word', **kw)
        sb = ttk.Scrollbar(body, command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')

        # 迁移旧日志（优先用 _build_ui 缓存的文本）
        content = getattr(self, '_log_buffer', '') or ''
        if not content and old is not None:
            try:
                content = old.get('1.0', 'end-1c')
            except Exception:
                content = ''
        if content:
            txt.configure(state='normal')
            txt.insert('end', content)
            txt.see('end')
            txt.configure(state='disabled')

        self.txt = txt
        return fl

    def _mk_progress_bars(self, master, compact=False):
        """双轨进度条：总进度 + 当前层文件进度。

        v3.5.1：改用 grid + 定宽省略标签。进度条吃掉全部剩余宽度，
        状态文字按字符数定宽并在放不下时自动省略，窗口怎么缩都不会把
        控件挤出可视区。
        """
        box = ttk.Frame(master)
        box.pack(fill='x')
        box.columnconfigure(1, weight=1)

        # ---- 总进度 ----
        ttk.Label(box, text='\u603B\u8FDB\u5EA6', width=(6 if compact else 8),
                  style='Hint.TLabel').grid(row=0, column=0, sticky='w', pady=(0, 4))
        self.progress_bar = ttk.Progressbar(
            box, variable=self.progress_var, maximum=100,
            style='Progress.Horizontal.TProgressbar')
        self.progress_bar.grid(row=0, column=1, sticky='ew', padx=6, pady=(0, 4))
        self.progress_state_lbl = FitLabel(
            box, var=self.progress_label, chars=(9 if compact else 15),
            anchor='e')
        self.progress_state_lbl.grid(row=0, column=2, sticky='ew', pady=(0, 4))

        # ---- 文件级进度 ----
        ttk.Label(box, text='\u5F53\u524D\u5C42', width=(6 if compact else 8),
                  style='Hint.TLabel').grid(row=1, column=0, sticky='w')
        self.file_progress_bar = ttk.Progressbar(
            box, variable=self.file_progress_var, maximum=100,
            style='FileProgress.Horizontal.TProgressbar')
        self.file_progress_bar.grid(row=1, column=1, sticky='ew', padx=6)
        self.file_state_lbl = FitLabel(
            box, var=self.file_progress_label, chars=(12 if compact else 26),
            style='Hint.TLabel', anchor='e')
        self.file_state_lbl.grid(row=1, column=2, sticky='ew')
        return box

    def _mk_steps_host(self, master):
        """创建承载 self.steps_frame 的可滚动容器。

        steps_frame 每层行由 _rebuild_steps() 填充；
        这里只提供带纵向滚动条的宿主，层数多时左栏内部独立滚动。
        画布给定自然尺寸（240x150），窄窗堆叠时按这个高度占位，
        宽窗时再由父容器拉伸铺满。
        """
        sf = ScrollFrame(master)
        try:
            sf.canvas.configure(width=240, height=150,
                                bg=self._theme_bg() or '#ffffff')
            sf.inner.columnconfigure(0, weight=1)
        except Exception:
            pass
        self.steps_frame = ttk.Frame(sf.inner)
        self.steps_frame.pack(fill='both', expand=True)
        sf.pack(fill='both', expand=True)
        self._steps_host = sf
        return sf

    def _bind_steps_wheel(self):
        """层矩阵内的滚轮滚动（行是动态重建的，所以每次重建后重绑一次）"""
        sf = getattr(self, '_steps_host', None)
        if sf is None:
            return

        def _wheel(ev):
            delta = 0
            num = getattr(ev, 'num', None)
            if num == 4:
                delta = -1
            elif num == 5:
                delta = 1
            else:
                raw = getattr(ev, 'delta', 0) or 0
                if raw:
                    delta = -1 if raw > 0 else 1
            if delta:
                try:
                    sf.canvas.yview_scroll(delta * 3, 'units')
                except Exception:
                    pass
            return 'break'

        def walk(w):
            for seq in ('<MouseWheel>', '<Button-4>', '<Button-5>'):
                try:
                    w.bind(seq, _wheel)      # 覆盖式绑定，重复调用不会叠加
                except Exception:
                    pass
            for child in w.winfo_children():
                walk(child)

        try:
            walk(self.steps_frame)
        except Exception:
            pass

    def _mk_engine_line(self, master):
        """引擎下拉 + 恢复自动检测（左栏 / 迷你舱共用）。"""
        row = ttk.Frame(master)
        row.pack(fill='x', pady=(4, 0))
        ttk.Label(row, text='\u9996\u9009\u5F15\u64CE:').pack(side='left')
        pref_cb = ttk.Combobox(row, textvariable=self.pref_var, state='readonly',
                               width=20,
                               values=[label for _k, label in ENGINE_PREFS])
        pref_cb.pack(side='left', padx=6, fill='x', expand=True)
        pref_cb.bind('<<ComboboxSelected>>', self._on_engine_pref_change)
        ttk.Button(row, text='\u6062\u590D\u81EA\u52A8\u68C0\u6D4B',
                   command=self._auto_engine).pack(side='left')
        # 状态标签由各布局自行创建并持有（self.engine_state_label），
        # 这里不再重复创建，避免 compact 模式下出现两个引擎状态标签。
        return row
    # ---------------- 模式 A：极客双栏工作台 ----------------
    def _build_workbench(self):
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill='both', expand=True, padx=12, pady=12)
        self.top = top

        # ===== 顶部全局工具栏（两行：标题+按钮 / 引擎状态）=====
        header = ttk.Frame(top)
        header.pack(fill='x', pady=(0, 8))

        h1 = ttk.Frame(header)
        h1.pack(fill='x')
        self._h1 = h1
        self._title_lbl = ttk.Label(
            h1, text=f'\U0001F4E6 \u591A\u5C42\u89E3\u538B\u5DE5\u4F5C\u53F0 v{APP_VERSION}',
            style='Title.TLabel')
        self._title_lbl.pack(side='left')

        # 按钮条：窄窗时整体下移一行，绝不把标题挤没
        self._hbtns = ttk.Frame(h1)
        self._hbtns.pack(side='right')
        ttk.Button(self._hbtns, text=self._mode_toggle_text(),
                   command=self.toggle_layout_mode).pack(side='right', padx=3)
        ttk.Button(self._hbtns, text='\u2753 \u9519\u8BEF\u7801/FAQ',
                   command=self._show_error_help).pack(side='right', padx=3)
        ttk.Button(self._hbtns, text='\U0001F3A8 \u8BBE\u7F6E',
                   command=self.open_settings).pack(side='right', padx=3)
        ttk.Button(self._hbtns, text='\U0001F527 \u9009\u62E9\u5F15\u64CE...',
                   command=self.open_engine_picker).pack(side='right', padx=3)

        # 引擎状态单独一行，超宽自动省略，不再和按钮抢宽度
        self.engine_state_label = FitLabel(header, var=self.engine_state,
                                           chars=24, style='Hint.TLabel')
        self.engine_state_label.pack(fill='x', pady=(3, 0))

        ttk.Separator(top, orient='horizontal').pack(fill='x', pady=(0, 8))

        # ===== 主内容区：整页可滚动 + 双栏 / 堆叠自适应 =====
        body_scroll = ScrollBody(top, bg=self._theme_bg())
        body_scroll.pack(fill='both', expand=True)
        self._body_scroll = body_scroll

        body = ttk.Frame(body_scroll.inner)
        body.pack(fill='both', expand=True)
        body.columnconfigure(0, weight=5)
        body.columnconfigure(1, weight=7)
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, minsize=260)
        body.columnconfigure(1, minsize=280)
        self._wb_body = body

        left = ttk.Frame(body)
        left.grid(row=0, column=0, sticky='nsew')
        left.columnconfigure(0, weight=1)
        right = ttk.Frame(body)
        right.grid(row=0, column=1, sticky='nsew', padx=(12, 0))
        right.columnconfigure(0, weight=1)
        self._wb_left = left
        self._wb_right = right
        self._wb_stacked = False
        self._header_narrow = None

        # ---------- 左栏 ----------
        left.rowconfigure(1, weight=1)

        # 01 源文件与输出净化策略
        f01 = ttk.LabelFrame(left, text='01 / \u6E90\u6587\u4EF6\u4E0E\u8F93\u51FA\u51C0\u5316\u7B56\u7565',
                             padding=8)
        f01.grid(row=0, column=0, sticky='ew', pady=(0, 6))
        f01.columnconfigure(0, weight=1)

        # 目标文件
        row = ttk.Frame(f01)
        row.pack(fill='x')
        ttk.Label(row, text='\u76EE\u6807\u6587\u4EF6', width=8,
                  style='Hint.TLabel').pack(side='left')
        ttk.Entry(row, textvariable=self.file_var, width=14).pack(side='left', fill='x',
                                                                  expand=True, padx=6)
        ttk.Button(row, text='\u6D4F\u89C8...',
                   command=self._browse_file).pack(side='left')

        # 输出目录
        row2 = ttk.Frame(f01)
        row2.pack(fill='x', pady=(5, 0))
        ttk.Label(row2, text='\u8F93\u51FA\u76EE\u5F55', width=8,
                  style='Hint.TLabel').pack(side='left')
        ttk.Entry(row2, textvariable=self.outdir_var, width=14).pack(
            side='left', fill='x', expand=True, padx=6)
        ttk.Button(row2, text='\u9009\u62E9\u76EE\u5F55...',
                   command=self._browse_dir).pack(side='left')
        FitLabel(f01, var=self.outdir_hint, style='Hint.TLabel').pack(
            fill='x', pady=(2, 0))

        # 最终输出到
        row3 = ttk.Frame(f01)
        row3.pack(fill='x', pady=(5, 0))
        ttk.Label(row3, text='\u6700\u7EC8\u8F93\u51FA\u5230', width=8,
                  style='Hint.TLabel').pack(side='left')
        fe_out = ttk.Entry(row3, textvariable=self.final_out_var, width=14)
        fe_out.pack(side='left', fill='x', expand=True, padx=6)
        fe_out.bind('<FocusOut>', self._on_final_out_change)
        fe_out.bind('<Return>', self._on_final_out_change)
        ttk.Button(row3, text='\u6D4F\u89C8...',
                   command=self._browse_final_out).pack(side='left', padx=2)
        ttk.Button(row3, text='\u6E05\u7A7A',
                   command=self._clear_final_out).pack(side='left')

        # 首选引擎
        self._mk_engine_line(f01)

        ttk.Separator(f01, orient='horizontal').pack(fill='x', pady=6)

        # 两个核心清理复选框
        ttk.Checkbutton(f01, text='\u53EA\u4FDD\u7559\u6700\u7EC8\u89E3\u538B\u6587\u4EF6\u5939',
                        variable=self.keep_final_var,
                        command=self._on_keep_final_change).pack(anchor='w')
        ttk.Checkbutton(f01, text='\u6574\u7406\u6700\u7EC8\u8F93\u51FA',
                        variable=self.organize_var,
                        command=self._on_organize_change).pack(anchor='w', pady=(3, 0))

        # 02 嵌套层数与每层密码矩阵
        f02 = ttk.LabelFrame(left,
                             text='02 / \u5D4C\u5957\u5C42\u6570\u4E0E\u6BCF\u5C42\u5BC6\u7801\u77E9\u9635',
                             padding=8)
        f02.grid(row=1, column=0, sticky='nsew')
        f02.columnconfigure(0, weight=1)

        crow = ttk.Frame(f02)
        crow.pack(fill='x', pady=(0, 6))
        ttk.Label(crow, text='\u8FDE\u7EED\u89E3\u538B\u6B21\u6570:').pack(side='left')
        self.cnt_cb = ttk.Combobox(crow, textvariable=self.cnt, state='readonly',
                                   width=6, values=list(LAYER_CHOICES))
        self.cnt_cb.pack(side='left', padx=8)
        self.cnt_cb.bind('<<ComboboxSelected>>', self._on_layers_change)
        self.cnt_cb.bind('<Return>', self._on_layers_change)
        ttk.Label(crow, text='\u5C42', style='Hint.TLabel').pack(side='left')

        self._mk_steps_host(f02)
        self._rebuild_steps()

        # ---------- 右栏 ----------
        right.rowconfigure(1, weight=1)

        # 03 双轨联动进度监控与任务控制
        f03 = ttk.LabelFrame(right,
                             text='03 / \u53CC\u8F68\u8054\u52A8\u8FDB\u5EA6\u76D1\u63A7\u4E0E\u4EFB\u52A1\u63A7\u5236',
                             padding=8)
        f03.grid(row=0, column=0, sticky='ew', pady=(0, 6))
        f03.columnconfigure(0, weight=1)

        self._mk_progress_bars(f03)

        ttk.Separator(f03, orient='horizontal').pack(fill='x', pady=6)

        fa = ttk.Frame(f03)
        fa.pack(fill='x')
        fa.columnconfigure(3, weight=1)
        self._fa = fa
        self._fa_narrow = None
        self.go_btn = ttk.Button(fa, text='\u25B6 \u5F00\u59CB\u89E3\u538B(Enter)',
                                 command=self._start)
        self.go_btn.grid(row=0, column=0, padx=(0, 4), sticky='w')
        self.cancel_btn = ttk.Button(fa, text='\u23F9 \u53D6\u6D88(Esc)',
                                     command=self._cancel, style='Cancel.TButton',
                                     state='disabled')
        self.cancel_btn.grid(row=0, column=1, padx=4, sticky='w')
        self._clear_btn = ttk.Button(fa, text='\U0001F9F9 \u6E05\u7A7A\u65E5\u5FD7',
                                     command=self._clear_log)
        self._clear_btn.grid(row=0, column=2, padx=4, sticky='w')
        self._exit_btn = ttk.Button(fa, text='\u9000\u51FA',
                                    command=self._on_close)
        self._exit_btn.grid(row=0, column=3, padx=2, sticky='e')
        fa.bind('<Configure>', self._fit_action_row, add='+')

        # 04 引擎流式输出（height 只作为自然高度，宽窗时依旧拉伸铺满）
        flog = self._mk_log_text(right, height=12)
        flog.grid(row=1, column=0, sticky='nsew')

        # 恢复按钮状态（切模式时如果正在跑，按钮要跟着变）
        if getattr(self, 'busy', False):
            try:
                self.go_btn.configure(state='disabled')
                self.cancel_btn.configure(state='normal')
            except Exception:
                pass

        # ===== 自适应回调 =====
        try:
            top.bind('<Configure>', self._fit_header, add='+')
            body.bind('<Configure>', self._on_wb_body_cfg, add='+')
            body_scroll.bind_wheel()
        except Exception:
            pass

    # ---------------- 自适应布局（v3.5.1） ----------------
    def _fit_action_row(self, ev=None):
        """任务按钮行：一行放不下时逐级换行，任何宽度都能点到每个按钮

        0 级  开始 | 取消 | 清空日志 ......... 退出
        1 级  开始 | 取消 | 清空日志
               ............................ 退出
        2 级  开始 | 取消
               清空日志 ................... 退出
        """
        if getattr(self, '_fa', None) is None or getattr(self, '_exit_btn', None) is None:
            return
        try:
            avail = self._fa.winfo_width()
            w0 = self.go_btn.winfo_reqwidth()
            w1 = self.cancel_btn.winfo_reqwidth()
            w2 = self._clear_btn.winfo_reqwidth()
            w3 = self._exit_btn.winfo_reqwidth()
        except Exception:
            return
        if avail <= 1:
            return
        if avail >= w0 + w1 + w2 + w3 + 28:
            lvl = 0
        elif avail >= w0 + w1 + w2 + 16:
            lvl = 1
        else:
            lvl = 2
        if lvl == getattr(self, '_fa_level', None):
            return
        self._fa_level = lvl
        try:
            if lvl == 0:
                self._clear_btn.grid_configure(row=0, column=2, columnspan=1,
                                               sticky='w', pady=0)
                self._exit_btn.grid_configure(row=0, column=3, columnspan=1,
                                              sticky='e', pady=0)
            elif lvl == 1:
                self._clear_btn.grid_configure(row=0, column=2, columnspan=1,
                                               sticky='w', pady=0)
                self._exit_btn.grid_configure(row=1, column=0, columnspan=4,
                                              sticky='e', pady=(4, 0))
            else:
                self._clear_btn.grid_configure(row=1, column=0, columnspan=1,
                                               sticky='w', pady=(4, 0))
                self._exit_btn.grid_configure(row=1, column=3, columnspan=1,
                                              sticky='e', pady=(4, 0))
        except Exception:
            pass

    def _theme_bg(self):
        """取当前主题的 Frame 背景色，让滚动画布与卡片同色"""
        try:
            c = ttk.Style(self.root).lookup('TFrame', 'background')
            if c:
                return c
        except Exception:
            pass
        try:
            return self.appearance.palette().get('base')
        except Exception:
            return None

    def _fit_header(self, _ev=None):
        """窄窗时把顶部按钮条换到标题下面一行"""
        t = getattr(self, '_title_lbl', None)
        b = getattr(self, '_hbtns', None)
        if t is None or b is None:
            return
        try:
            avail = self.top.winfo_width() - 24
            need = t.winfo_reqwidth() + b.winfo_reqwidth() + 28
        except Exception:
            return
        if avail <= 1:
            return
        narrow = avail < need
        if narrow == getattr(self, '_header_narrow', None):
            return
        self._header_narrow = narrow
        try:
            b.pack_forget()
            if narrow:
                b.pack(in_=self._h1, side='top', anchor='w', pady=(6, 0))
            else:
                b.pack(in_=self._h1, side='right')
        except Exception:
            pass

    def _wb_needed_width(self):
        """双栏并排所需的最小宽度（含左右间距）"""
        try:
            return (self._wb_left.winfo_reqwidth()
                    + self._wb_right.winfo_reqwidth() + 14)
        except Exception:
            return 900

    def _on_wb_body_cfg(self, ev):
        if ev.widget is not getattr(self, '_wb_body', None):
            return
        need = self._wb_needed_width() * 0.9
        # 2% 死区，避免在临界宽度上反复横跳
        if self._wb_stacked:
            if ev.width > need * 1.02:
                self._apply_wb_layout(False)
        else:
            if ev.width < need * 0.98:
                self._apply_wb_layout(True)

    def _apply_wb_layout(self, stacked):
        """stacked=True 时左右栏改为上下堆叠，全部内容可纵向滚动"""
        body = getattr(self, '_wb_body', None)
        left = getattr(self, '_wb_left', None)
        right = getattr(self, '_wb_right', None)
        if body is None or left is None or right is None:
            return
        if stacked == getattr(self, '_wb_stacked', None):
            return
        self._wb_stacked = stacked
        try:
            if stacked:
                # 堆叠时不再要求双栏各自的最小宽度，否则小窗会被顶宽
                body.columnconfigure(0, minsize=0)
                body.columnconfigure(1, minsize=0)
                left.grid_configure(row=0, column=0, columnspan=2,
                                    sticky='ew', padx=0, pady=(0, 8))
                right.grid_configure(row=1, column=0, columnspan=2,
                                     sticky='nsew', padx=0, pady=0)
                body.rowconfigure(0, weight=0)
                body.rowconfigure(1, weight=1, minsize=180)
                left.rowconfigure(1, weight=0)
            else:
                body.columnconfigure(0, minsize=260)
                body.columnconfigure(1, minsize=280)
                left.grid_configure(row=0, column=0, columnspan=1,
                                    sticky='nsew', padx=0, pady=0)
                right.grid_configure(row=0, column=1, columnspan=1,
                                     sticky='nsew', padx=(12, 0), pady=0)
                body.rowconfigure(0, weight=1)
                body.rowconfigure(1, weight=0, minsize=0)
                left.rowconfigure(1, weight=1)
        except Exception:
            pass
        # 布局尺寸变了，让滚动区重新算一次（布局真正生效要等事件循环）
        self._wb_refresh_scroll()

    def _wb_refresh_scroll(self):
        """布局改动后重算滚动区：立刻一次 + 事件循环后一次 + 稍后再兜一次"""
        sb = getattr(self, '_body_scroll', None)
        if sb is None:
            return
        try:
            sb.refresh()
        except Exception:
            pass
        try:
            self.root.after_idle(sb.refresh)
            self.root.after(60, sb.refresh)
        except Exception:
            pass

    def _focus_progress_area(self):
        """堆叠布局时把视口滚到「进度 / 日志」那一栏"""
        if not getattr(self, '_wb_stacked', False):
            return
        sb = getattr(self, '_body_scroll', None)
        right = getattr(self, '_wb_right', None)
        if sb is None or right is None:
            return

        def _do():
            try:
                total = max(1, sb.inner.winfo_height())
                sb.canvas.yview_moveto(max(0.0, (right.winfo_y() - 8) / float(total)))
            except Exception:
                pass

        try:
            self.root.after_idle(_do)
        except Exception:
            pass

        # ---------------- 模式 B：轻量悬浮迷你舱 ----------------
    def _build_compact(self):
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill='both', expand=True, padx=8, pady=8)
        self.top = top

        # ===== 顶部紧凑栏 =====
        header = ttk.Frame(top)
        header.pack(fill='x', pady=(0, 6))
        ttk.Label(header, text='\U0001F4E6 \u591A\u5C42\u89E3\u538B \u00B7 \u8FF7\u4F60\u8231',
                  style='Title.TLabel').pack(side='left')
        ttk.Button(header, text='\U0001F5A5\uFE0F \u5C55\u5F00\u53CC\u680F\u5DE5\u4F5C\u53F0',
                   command=self.toggle_layout_mode).pack(side='right', padx=2)
        ttk.Button(header, text='\u2699\uFE0F',
                   command=self.open_settings).pack(side='right', padx=2)

        # ===== 拖拽靶心与层数快选卡 =====
        fdrop = ttk.LabelFrame(top, text='\U0001F3AF \u62D6\u62FD\u9776\u5FC3\u4E0E\u5C42\u6570\u5FEB\u9009',
                               padding=8)
        fdrop.pack(fill='x', pady=(0, 6))

        row = ttk.Frame(fdrop)
        row.pack(fill='x')
        ttk.Entry(row, textvariable=self.file_var).pack(side='left', fill='x',
                                                       expand=True, padx=(0, 5))
        ttk.Button(row, text='\u6D4F\u89C8...',
                   command=self._browse_file).pack(side='left')

        row2 = ttk.Frame(fdrop)
        row2.pack(fill='x', pady=(5, 0))
        ttk.Label(row2, text='\u5C42\u6570:').pack(side='left')
        self.cnt_cb = ttk.Combobox(row2, textvariable=self.cnt, state='readonly',
                                   width=6, values=list(LAYER_CHOICES))
        self.cnt_cb.pack(side='left', padx=6)
        self.cnt_cb.bind('<<ComboboxSelected>>', self._on_layers_change)
        self.cnt_cb.bind('<Return>', self._on_layers_change)
        ttk.Label(row2, text='|', style='Hint.TLabel').pack(side='left', padx=(8, 4))
        self.engine_state_label = FitLabel(row2, var=self.engine_state, chars=10,
                                           style='Hint.TLabel')
        self.engine_state_label.pack(side='left', fill='x', expand=True)

        # ===== 双轨迷你进度与主控卡 =====
        fprog = ttk.LabelFrame(top, text='\U0001F4CA \u53CC\u8F68\u8FDB\u5EA6\u4E0E\u4E3B\u63A7',
                               padding=8)
        fprog.pack(fill='x', pady=(0, 6))

        self._mk_progress_bars(fprog, compact=True)

        brow = ttk.Frame(fprog)
        brow.pack(fill='x', pady=(8, 0))
        self.go_btn = ttk.Button(brow, text='\u25B6 \u4E00\u952E\u89E3\u538B(Enter)',
                                 command=self._start)
        self.go_btn.pack(side='left', fill='x', expand=True, padx=(0, 4))
        self.cancel_btn = ttk.Button(brow, text='\u23F9 \u53D6\u6D88(Esc)',
                                     command=self._cancel, style='Cancel.TButton',
                                     state='disabled')
        self.cancel_btn.pack(side='left', fill='x', expand=True, padx=(4, 0))

        # ===== 底部双抽屉切换按钮 =====
        drawer_bar = ttk.Frame(top)
        drawer_bar.pack(fill='x', pady=(4, 0))
        ttk.Button(drawer_bar, text='\U0001F511 \u6BCF\u5C42\u5BC6\u7801\u4E0E\u6E05\u7406\u7B56\u7565',
                   command=self._toggle_drawer_pw).pack(side='left', fill='x',
                                                        expand=True, padx=(0, 3))
        ttk.Button(drawer_bar, text='\U0001F4DC \u5B9E\u65F6\u65E5\u5FD7',
                   command=self._toggle_drawer_log).pack(side='left', fill='x',
                                                         expand=True, padx=(3, 0))

        # ===== 抽屉 1：每层密码与清理策略 =====
        # 关键：即使收起也完整创建并挂载 steps_frame / rows
        self._drawer_pw = ttk.LabelFrame(top,
                                         text='\U0001F511 \u6BCF\u5C42\u5BC6\u7801\u4E0E\u6E05\u7406\u7B56\u7565',
                                         padding=8)

        # 清理策略两个复选框（迷你舱里也需要能勾）
        ttk.Checkbutton(self._drawer_pw, text='\u53EA\u4FDD\u7559\u6700\u7EC8\u89E3\u538B\u6587\u4EF6\u5939',
                        variable=self.keep_final_var,
                        command=self._on_keep_final_change).pack(anchor='w')
        ttk.Checkbutton(self._drawer_pw, text='\u6574\u7406\u6700\u7EC8\u8F93\u51FA',
                        variable=self.organize_var,
                        command=self._on_organize_change).pack(anchor='w', pady=(3, 0))

        # 最终输出到（迷你舱里也保留，否则 organize 没法指定位置）
        fo = ttk.Frame(self._drawer_pw)
        fo.pack(fill='x', pady=(3, 0))
        ttk.Label(fo, text='\u6700\u7EC8\u8F93\u51FA\u5230:', style='Hint.TLabel').pack(side='left')
        fe2 = ttk.Entry(fo, textvariable=self.final_out_var)
        fe2.pack(side='left', fill='x', expand=True, padx=4)
        fe2.bind('<FocusOut>', self._on_final_out_change)
        fe2.bind('<Return>', self._on_final_out_change)
        ttk.Button(fo, text='...',
                   command=self._browse_final_out).pack(side='left')

        # 首选引擎（迷你舱里也要能切）
        self._mk_engine_line(self._drawer_pw)

        # 输出目录提示
        FitLabel(self._drawer_pw, var=self.outdir_hint,
                 style='Hint.TLabel').pack(fill='x', pady=(3, 0))

        # 输出目录（迷你舱里也保留）
        od = ttk.Frame(self._drawer_pw)
        od.pack(fill='x', pady=(3, 0))
        ttk.Label(od, text='\u8F93\u51FA\u76EE\u5F55:', style='Hint.TLabel').pack(side='left')
        ttk.Entry(od, textvariable=self.outdir_var).pack(side='left', fill='x',
                                                        expand=True, padx=4)
        ttk.Button(od, text='...',
                   command=self._browse_dir).pack(side='left')

        # 每层矩阵（可滚动）
        self._mk_steps_host(self._drawer_pw)
        self._rebuild_steps()

        # ===== 抽屉 2：实时日志 =====
        # 关键：即使收起也完整创建 self.txt
        self._drawer_log = ttk.LabelFrame(top, text='\U0001F4DC \u5B9E\u65F6\u65E5\u5FD7',
                                          padding=6)
        self._mk_log_text(self._drawer_log, height=8, wrap_frame=False)

        # 按当前抽屉状态决定是否 pack
        if self._drawer_pw_open:
            self._drawer_pw.pack(fill='both', expand=True, pady=(6, 0))
        if self._drawer_log_open:
            self._drawer_log.pack(fill='both', expand=True, pady=(6, 0))

        # 恢复按钮状态
        if getattr(self, 'busy', False):
            try:
                self.go_btn.configure(state='disabled')
                self.cancel_btn.configure(state='normal')
            except Exception:
                pass

    # ---------------- 迷你舱抽屉控制 ----------------
    def _toggle_drawer_pw(self):
        # only exists in compact mode; ignore otherwise
        if self.layout_mode != 'compact' or getattr(self, '_drawer_pw', None) is None:
            return
        self._drawer_pw_open = not self._drawer_pw_open
        try:
            if self._drawer_pw_open:
                self._drawer_pw.pack(fill='both', expand=True, pady=(6, 0))
            else:
                self._drawer_pw.pack_forget()
        except Exception:
            pass
        self._fit_compact_geometry()

    def _toggle_drawer_log(self):
        # only exists in compact mode; ignore otherwise
        if self.layout_mode != 'compact' or getattr(self, '_drawer_log', None) is None:
            return
        self._drawer_log_open = not self._drawer_log_open
        try:
            if self._drawer_log_open:
                self._drawer_log.pack(fill='both', expand=True, pady=(6, 0))
            else:
                self._drawer_log.pack_forget()
        except Exception:
            pass
        self._fit_compact_geometry()

    def _fit_compact_geometry(self):
        """紧凑模式按抽屉开合调整高度，保留窗口当前坐标不跳动。"""
        if self.layout_mode != 'compact':
            return
        try:
            # 保留 +X+Y 偏移，避免窗口跳回左上角
            cur = self.root.geometry()
            m = re.search(r'[+-]\d+[+-]\d+$', cur)
            pos = m.group(0) if m else ''
            k = self._dpi_factor()
            h = int((660 if self._drawer_open_any() else 380) * k)
            w = int(430 * k)
            self.root.geometry('%dx%d%s' % (w, h, pos))
        except Exception:
            pass
    # ---------------- 模式无缝切换 ----------------
    def toggle_layout_mode(self):
        """双模式切换：保留日志、每层输入与窗口状态。

        解压进行中禁止切换：销毁重建控件会打断 _pump 的 after 链，
        并可能与主线程正在执行的进度更新撞车。
        """
        if getattr(self, 'busy', False):
            try:
                messagebox.showinfo(
                    '任务进行中',
                    '解压任务正在运行，无法切换布局。\n\n'
                    '请等待完成，或先点「取消」。')
            except Exception:
                pass
            return
        # 1. 暂存日志
        log_text = ''
        try:
            log_text = self.txt.get('1.0', 'end-1c')
        except Exception:
            log_text = ''

        # 2. 暂存每层 mode / ext / pw
        snapshot = []
        for row in (getattr(self, 'rows', None) or []):
            try:
                snapshot.append({
                    'idx': row.get('idx'),
                    'mode': row['mode'].get(),
                    'ext': row['ext'].get(),
                    'pw': row['pw'].get(),
                })
            except Exception:
                continue

        # 3. 记住当前窗口几何，切完再套用新模式几何
        try:
            self.settings.set('window_geometry_%s' % self.layout_mode,
                              self.root.geometry())
        except Exception:
            pass

        # 4. 切模式并持久化
        new_mode = 'compact' if self.layout_mode == 'workbench' else 'workbench'
        self.layout_mode = new_mode
        try:
            self.settings.set('ui_layout_mode', new_mode)
            self.settings.save()
        except Exception:
            pass

        # 5. 重建外壳（bg_canvas 保留，top 重建）
        self._build_ui()

        # 6. 恢复每层输入
        self._restore_rows(snapshot)

        # 7. 日志已由 _mk_log_text 通过 _log_buffer 恢复，这里只补差异
        #    （_build_ui 之后若又产生了新行，不覆盖，仅追加）
        if log_text:
            try:
                current = self.txt.get('1.0', 'end-1c')
                if not current:
                    self.txt.configure(state='normal')
                    self.txt.insert('1.0', log_text)
                    self.txt.see('end')
                    self.txt.configure(state='disabled')
                elif current != log_text and not current.startswith(log_text):
                    # 兜底：内容明显不一致时才整体替换
                    self.txt.configure(state='normal')
                    self.txt.delete('1.0', 'end')
                    self.txt.insert('1.0', log_text)
                    self.txt.see('end')
                    self.txt.configure(state='disabled')
            except Exception:
                pass

        # 8. 重新套用主题与背景图
        try:
            self._apply_appearance(force=True)
        except Exception:
            pass

        # 9. 恢复按钮忙碌态
        if getattr(self, 'busy', False):
            try:
                self.go_btn.configure(state='disabled')
                self.cancel_btn.configure(state='normal')
            except Exception:
                pass

    def _restore_rows(self, snapshot):
        """把切换前每层的 mode / ext / pw 写回新建的 rows。

        _rebuild_steps() 会按当前 cnt 重建行并带上密码桶默认值，
        这里再用快照覆盖，保证用户手填的内容不丢。
        """
        if not snapshot:
            return
        rows = getattr(self, 'rows', None) or []
        by_idx = {}
        for rec in snapshot:
            try:
                by_idx[int(rec.get('idx'))] = rec
            except Exception:
                continue
        for row in rows:
            rec = by_idx.get(row.get('idx'))
            if not rec:
                continue
            for key in ('mode', 'ext', 'pw'):
                val = rec.get(key)
                if val is None:
                    continue
                try:
                    row[key].set(val)
                except Exception:
                    pass

    def _show_error_help(self):
        try:
            dlg = tk.Toplevel(self.root)
            dlg.title('错误码说明与 FAQ')
            dlg.geometry('680x600')
            dlg.transient(self.root)
            dlg.resizable(True, True)
            pad = ttk.Frame(dlg, padding=10)
            pad.pack(fill='both', expand=True)
            pal = self.appearance.palette()
            dlg.configure(bg=pal['base'])
            txt = tk.Text(pad, wrap='word', font=self.appearance.ui_font(-1),
                          bg=pal['log_bg'], fg=pal['log_fg'],
                          insertbackground=pal['fg'],
                          selectbackground=pal['select_bg'],
                          selectforeground=pal['select_fg'])
            sb = ttk.Scrollbar(pad, command=txt.yview)
            txt.configure(yscrollcommand=sb.set)
            txt.pack(side='left', fill='both', expand=True)
            sb.pack(side='right', fill='y')
            txt.insert('end', ERROR_FAQ_TEXT)
            txt.configure(state='disabled')
            ttk.Button(dlg, text='关闭', command=dlg.destroy).pack(pady=6)
            dlg.bind('<Escape>', lambda e: dlg.destroy())
            dlg.update_idletasks()
            w, h = dlg.winfo_width(), dlg.winfo_height()
            x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
            y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 2
            dlg.geometry(f"+{max(0, x)}+{max(0, y)}")
        except Exception:
            pass

    def _choose_engine(self):
        fp = filedialog.askopenfilename(
            title='选择解压引擎（WinRAR.exe / 7z.exe / Bandizip.exe / bz.exe / UnRAR.exe）',
            filetypes=[('解压引擎', '*.exe'), ('所有文件', '*.*')])
        if not fp:
            return
        try:
            desc = self.engine.apply_manual(fp)
            self.engine_var.set(os.path.abspath(fp))
            self._save_engine_cfg(os.path.abspath(fp))
            self._refresh_engine_label()
            self._log('✓ ' + desc)
            self._log('  路径: ' + os.path.abspath(fp) + '（已记忆）')
        except AppError as e:
            messagebox.showerror('引擎无效', str(e))
        except Exception as e:
            messagebox.showerror('引擎无效', str(e))

    def _auto_engine(self):
        self.engine.manual = ''
        self.engine.auto_detect()
        self.engine_var.set('')
        self.settings.set('engine', '')
        self.settings.save()
        self._refresh_engine_label()
        if self.engine.available:
            self._log('✓ 已恢复自动检测:')
            self._log(self.engine.summary())
        else:
            self._log('自动检测未找到引擎，请手动选择。')

    def _rebuild_steps(self):
        for w in self.steps_frame.winfo_children():
            w.destroy()
        self.rows = []
        n = self.cnt.get()
        for i in range(1, n + 1):
            # v3.5.1：每层拆成两行（模式/格式 + 密码），
            # 无论窗口多窄都不会把「本层密码」挤出可视区
            f = ttk.Frame(self.steps_frame)
            f.pack(fill='x', pady=(2, 0))
            line1 = ttk.Frame(f)
            line1.pack(fill='x')
            # 复用已有的 Var（同一层号始终是同一个对象）
            slot = self._row_vars.setdefault(
                i, {'mode': tk.StringVar(value='auto'),
                    'ext': tk.StringVar(value='zip'),
                    'pw': tk.StringVar(value='')})
            mode = slot['mode']
            ext = slot['ext']
            pw = slot['pw']
            # 密码初始值：仅当它还是空的时候才用默认值填充
            if not pw.get():
                pw.set(self.passwords.default_for(i))
            ttk.Label(line1, text=f'\u7B2C{i}\u5C42:', style='Step.TLabel',
                      width=7).pack(side='left')
            ttk.Radiobutton(line1, text='\u81EA\u52A8', value='auto',
                            variable=mode).pack(side='left', padx=1)
            ttk.Radiobutton(line1, text='\u5F3A\u5236', value='force',
                            variable=mode).pack(side='left', padx=1)
            ttk.Label(line1, text='|', style='Hint.TLabel').pack(side='left', padx=4)
            for e in ('zip', 'rar', '7z'):
                ttk.Radiobutton(line1, text=e, value=e,
                                variable=ext).pack(side='left', padx=1)

            line2 = ttk.Frame(f)
            line2.pack(fill='x', pady=(1, 3))
            ttk.Label(line2, text='\u672C\u5C42\u5BC6\u7801:', width=10,
                      style='Hint.TLabel').pack(side='left')
            ttk.Combobox(line2, textvariable=pw,
                         values=self.passwords.bucket(i) if self.passwords.bucket(i) else [''],
                         width=12).pack(side='left', fill='x', expand=True, padx=(0, 2))
            self.rows.append({'mode': mode, 'ext': ext, 'pw': pw, 'idx': i})
        self._bind_steps_wheel()
        # 层数变了，整页内容高度也变了
        if getattr(self, 'layout_mode', '') == 'workbench':
            self._wb_refresh_scroll()

    def _setup_dnd(self):
        if self._dnd_tag:
            try:
                self.root.drop_target_register(self._dnd_tag)
                self.root.dnd_bind('<<Drop>>', self._on_drop)
                return
            except Exception:
                pass
        try:
            import windnd
            windnd.hook_dropfiles(self.root, func=lambda fs: self._load_file(self._first(fs)))
        except Exception:
            self._log('窗口拖拽不可用，请用"浏览"或把文件拖到 .exe 图标。')

    @staticmethod
    def _first(files):
        for raw in files or []:
            fp = raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else str(raw)
            fp = fp.strip('{}').strip('"')
            if os.path.isfile(fp):
                return fp
        return None

    def _on_drop(self, ev):
        fp = self._first((ev.data or '').split())
        if fp:
            self._load_file(fp)

    def _log(self, s):
        self.logq.put(s)
        try:
            self._disk_lines.append(s)
        except Exception:
            pass

    def _clear_log(self):
        self.txt.configure(state='normal')
        self.txt.delete('1.0', 'end')
        self.txt.configure(state='disabled')

    def _ensure_pump(self):
        """保证「日志泵」始终有一条在跑。

        改动(FIX-LOG)：原 _pump 在 _finish 之后直接 return，after 链断掉，
        导致第一次解压结束后，之后的解压日志再也不进文本框（进度条却照动）。
        现在改成幂等的启动方式，任何入口都可以安全调用。
        """
        if getattr(self, '_pump_running', False):
            return
        self._pump_running = True
        try:
            self.root.after(120, self._pump)
        except Exception:
            self._pump_running = False

    def _drain_log(self):
        """把队列里积压的日志一次性写进文本框（批量插入，长日志不卡）"""
        txt = getattr(self, 'txt', None)
        if txt is None:
            return
        n = 0
        try:
            while True:
                msg = self.logq.get_nowait()
                n += 1
                if n == 1:
                    txt.configure(state='normal')
                txt.insert('end', msg + '\n')
        except queue.Empty:
            pass
        except Exception:
            pass
        if n:
            try:
                txt.see('end')
                txt.configure(state='disabled')
            except Exception:
                pass

    def _pump(self):
        """日志泵：每 120ms 取一次队列，永不自行终止"""
        self._pump_running = True
        try:
            self._drain_log()
        except Exception:
            pass
        try:
            if self.done_ev.is_set() and self.result is not None:
                self._finish(self.result)
        except Exception:
            try:
                self._log('收尾处理异常: %s' % traceback.format_exc(limit=3))
            except Exception:
                pass
        finally:
            # 无论成功、异常还是弹窗，都要继续调度
            try:
                self.root.after(120, self._pump)
            except Exception:
                self._pump_running = False

    def _save_disk_log(self):
        try:
            logdir = self.passwords.dir / 'logs'
            logdir.mkdir(parents=True, exist_ok=True)
            fname = datetime.now().strftime('%Y%m%d_%H%M%S') + '.log'
            (logdir / fname).write_text('\n'.join(self._disk_lines), encoding='utf-8')
            return str(logdir / fname)
        except Exception:
            return None

    def _browse_file(self):
        fp = filedialog.askopenfilename(
            title='选择任意文件',
            filetypes=[('所有文件', '*.*'), ('压缩文件', '*.zip *.rar *.7z')])
        if fp:
            self._load_file(fp)

    def _browse_dir(self):
        d = filedialog.askdirectory(title='选择输出文件夹')
        if d:
            self.outdir_var.set(os.path.abspath(d))
            self.outdir_hint.set(f'当前：{d}')

    def _load_file(self, fp):
        fp = os.path.abspath(fp)
        if not os.path.isfile(fp):
            messagebox.showwarning('提示', f'文件不存在:\n{fp}')
            return
        self.file_var.set(fp)
        self._log('')
        self._log(f'文件: {os.path.basename(fp)}')
        self._log(f'大小: {get_file_size_str(os.path.getsize(fp))}')
        self._log(f'路径: {fp}')
        t = sniff_header(fp)
        if t:
            self._log(f'文件头识别: {t.upper()} 压缩格式')
        else:
            self._log(f'文件头前16字节: {header_hex(fp)}')
            self._log('开头无签名 → 将按强制改名流程尝试')

    def _cancel(self):
        """取消：立刻给反馈，并尽快结束引擎进程"""
        if not self.busy:
            return
        if self.cancel_event.is_set():
            self._log('已在取消中，请稍候（正在结束解压引擎）...')
            return
        self.cancel_event.set()
        self._log('正在取消任务...')
        self.progress_label.set('取消中...')
        try:
            self.file_progress_label.set('正在结束解压引擎...')
        except Exception:
            pass
        try:
            self.cancel_btn.configure(state='disabled')
        except Exception:
            pass

    def _start(self):
        self._ensure_pump()      # 万一 after 链意外断掉，这里兜一次
        if self.busy:
            return
        if not self.engine.available:
            messagebox.showwarning(
                '未选择引擎',
                '未检测到解压引擎。\n\n请安装 WinRAR / 7-Zip / Bandizip 任一种，'
                '或点"选择引擎..."手动指定。')
            return
        raw = self.file_var.get().strip()
        if not raw:
            messagebox.showwarning('未选文件', '请先选择或拖入文件。')
            return
        fp = os.path.abspath(raw)
        if not os.path.isfile(fp):
            messagebox.showerror('错误', f'文件不存在:\n{fp}')
            return

        # 改动(FIX-C8)：层数框是 Radiobutton 但值可能被手改/记忆成非数字，
        # int() 抛 ValueError 会让按钮回调崩在 GUI 线程（用户看到"点了没反应"）。
        try:
            n = max(1, min(LAYER_MAX, int(str(self.cnt.get() or 1).strip())))
        except (ValueError, TypeError):
            messagebox.showerror('错误', '解压层数无效，请选择 1~%d 之间的数字。' % LAYER_MAX)
            return
        self.settings.set('layers', n)
        self.settings.save()
        typed_pws = {}
        for row in self.rows:
            p = row['pw'].get().strip() or None
            typed_pws[row['idx']] = p
            if p:
                self.passwords.remember_typed(row['idx'], p)

        modes = {row['idx']: (row['mode'].get(), row['ext'].get()) for row in self.rows}
        outdir = self._resolve_outdir(fp)

        self.cancel_event.clear()
        self.busy = True
        self.go_btn.configure(state='disabled')
        self.cancel_btn.configure(state='normal')
        # 堆叠布局下，滚动到进度区，让用户立刻看到进度与日志
        self._focus_progress_area()
        self._cur_step = 0
        self._cur_total = n
        self._cur_status = '准备中'
        self.progress_var.set(0)
        self.progress_label.set('准备中...')
        self.file_progress_var.set(0)
        self.file_progress_label.set('')
        self.done_ev.clear()
        self.result = None

        self._log('已提前记忆各层填写的密码。')
        self._log('')
        self._log('=' * 62)
        self._log(f'任务: {os.path.basename(fp)}（计划 {n} 层）')
        self._log(f'输出根目录: {outdir}')
        self._log('任务已在后台启动，界面可正常操作...')

        worker = threading.Thread(
            target=self._work,
            args=(fp, outdir, n, typed_pws, modes),
            daemon=True)
        worker.start()

    def _resolve_outdir(self, source_file):
        custom = self.outdir_var.get().strip()
        if custom:
            d = os.path.abspath(custom)
            try:
                os.makedirs(d, exist_ok=True)
            except Exception:
                self._log(f'警告: 无法创建目录 {d}，改用默认目录。')
                return str(Path(source_file).parent)
            return d
        return str(Path(source_file).parent)

    def _update_progress(self, step, total, status):
        self._cur_step, self._cur_total, self._cur_status = step, total, status
        progress = (step - 1) / total * 100
        self.root.after(0, lambda: self.progress_var.set(progress))
        self.root.after(0, lambda: self.progress_label.set(f'第 {step}/{total} 层 — {status}'))

    def _update_file_progress(self, percent, speed_str, status_str):
        """文件级进度条 + 主进度条联动（所有解压引擎通用）

        主进度条 = 已完成层数 + 当前层内的进度：
          · 命令行引擎（UnRAR / Rar / 7z / bz）→ 引擎输出的真实百分比
          · 图形界面引擎（WinRAR / Bandizip GUI）→ 输出体积估算百分比
        无论用哪个引擎，主进度条都不会一直停在 0%。
        """
        try:
            pct = max(0.0, min(100.0, float(percent or 0)))
        except Exception:
            pct = 0.0
        self.root.after(0, lambda: self.file_progress_var.set(pct))
        self.root.after(0, lambda: self.file_progress_label.set(status_str))
        step = getattr(self, '_cur_step', 0)
        total = getattr(self, '_cur_total', 0)
        if step and total:
            overall = ((step - 1) + pct / 100.0) / float(total) * 100.0
            base = getattr(self, '_cur_status', '解压中')
            self.root.after(0, lambda: self.progress_var.set(overall))
            self.root.after(0, lambda: self.progress_label.set(
                f'第 {step}/{total} 层 — {base} {pct:.0f}%'))

    def _work(self, fp, outdir, n, typed_pws, modes):
        res = {'ok': 0, 'total': n, 'open_dir': None, 'error': None, 'cancelled': False}
        try:
            current = fp
            current_fmt = sniff_header(fp)
            layer_dirs = []          # 本次任务产生的各层产物目录
            for idx in range(n):
                if self.cancel_event.is_set():
                    res['cancelled'] = True
                    self._log('任务已取消。')
                    break
                step_i = idx + 1
                mode, force_ext = modes.get(step_i, ('auto', 'zip'))
                pw = typed_pws.get(step_i)
                self._update_progress(step_i, n, '解压中...')
                self._log('')
                self._log(f'--- 第 {step_i}/{n} 层 ---  输入: {os.path.basename(current)}')
                try:
                    produced, out_layer = self._run_one_step(
                        current, outdir, mode, force_ext, pw, step_i, current_fmt)
                    res['ok'] += 1
                    res['open_dir'] = out_layer
                    self._log(f'  第{step_i}层成功，产物目录: {os.path.basename(out_layer)}')
                    self._learn_ratio(current, out_layer)
                    layer_dirs.append(out_layer)
                    self._log(f'  产出 {len(produced)} 个文件:')
                    for f in produced[:12]:
                        self._log(f'    · {os.path.basename(f)}')
                    if len(produced) > 12:
                        self._log(f'    · 另 {len(produced)-12} 个...')
                    if idx < n - 1:
                        nxt = self._find_next_layer(produced)
                        if nxt:
                            current = nxt
                            current_fmt = sniff_header(current)
                            self._log(f'  下一层输入已切换为本层产物: {os.path.basename(nxt)}')
                        else:
                            self._log('  未发现下一层压缩数据 → 提前终止。')
                            break
                except AppError as e:
                    if e.code == ErrorCode.CANCELLED:
                        res['cancelled'] = True
                        self._log('任务已取消。')
                        break
                    self._log(f'错误: {e}')
                    res['error'] = str(e)
                    break
                except Exception as e:
                    self._log(f'错误: [未分类] {e}')
                    res['error'] = str(e)
                    break
            # 任务跑完（含提前终止）后按设置清理中间层 / 整理最终输出
            self._cleanup_layers(layer_dirs, res, outdir)
            if res.get('open_dir'):
                organized = self._organize_final_output(res['open_dir'], outdir, res)
                if organized:
                    res['open_dir'] = organized
        except AppError as e:
            res['error'] = str(e)
            self._log(f'致命错误: {e}')
        except Exception:
            res['error'] = '未分类异常'
            self._log('致命错误: ' + traceback.format_exc())
        finally:
            try:
                self.settings.save()      # 保存学习到的压缩比等设置
            except Exception:
                pass
            self._log('')
            self._log('=' * 62)
            if res['cancelled']:
                self._log(f"结束: 用户取消（已完成 {res['ok']}/{n} 层）。")
            else:
                self._log(f"结束: {res['ok']}/{n} 层成功。")
            log_path = self._save_disk_log()
            if log_path:
                self._log(f'日志已保存: {log_path}')
            # v3.2: 重置文件进度条
            # 改动(FIX-C4)：原实现这两个 root.after 在 done_ev.set() 之前，
            # 若主窗口正在销毁/关闭，after() 会抛
            #   RuntimeError: main thread is not in main loop
            # 一旦抛出，done_ev.set() 永不执行 → _pump 永远等 → 界面卡在
            # "取消中..."（正是用户遇到的现象）。
            # 改为：先 set done_ev（保证 UI 一定收到"完成"信号），
            # 再尽力重置进度条，失败也不影响收尾。
            self.result = res
            self.done_ev.set()
            try:
                self.root.after(0, lambda: self.file_progress_var.set(0))
                self.root.after(0, lambda: self.file_progress_label.set(''))
            except Exception as _e:
                logging.debug('重置进度条失败（窗口可能已关闭）: %s', _e)

    def _learn_ratio(self, archive, out_layer):
        """记录本层实际压缩比，下次据此把 GUI 引擎的进度估算得更准"""
        try:
            if not archive or not os.path.isfile(archive):
                return
            arch_size = os.path.getsize(archive)
            out_size = get_dir_size(out_layer)
            if arch_size <= 0 or out_size <= 0:
                return
            ratio = max(0.2, min(50.0, out_size / float(arch_size)))
            self.settings.set('ratio_hint', round(ratio, 2))
        except Exception:
            pass

    def _find_next_layer(self, files):
        if self.cancel_event.is_set():
            return None
        for f in files:
            if Path(f).suffix.lower() in ARCHIVE_EXTS:
                return f
        for f in files:
            if sniff_header(f):
                return f
        big = [f for f in files if os.path.getsize(f) >= 1024 * 1024]
        if big:
            big.sort(key=os.path.getsize, reverse=True)
            for f in big[:3]:
                if self.cancel_event.is_set():
                    return None
                if deep_scan(f, cancel_event=self.cancel_event):
                    return f
        return None

    def _run_one_step(self, filepath, outdir, mode, force_ext, pw, step_i, current_fmt):
        stem = Path(filepath).stem or 'file'
        layer_dir = unique_dirpath(outdir, f"{stem}_解压{step_i}")
        try:
            os.makedirs(layer_dir, exist_ok=True)
        except PermissionError:
            raise AppError(ErrorCode.PERMISSION_DENIED, layer_dir)
        self._log(f'  本层产物文件夹: {os.path.basename(layer_dir)}')

        if self.cancel_event.is_set():
            raise AppError(ErrorCode.CANCELLED)

        if mode == 'force':
            work = self._prepare_archive(filepath, force_ext, outdir, stem)
            files = self._try_passwords(work, layer_dir, pw, fmt=force_ext, step=step_i)
            return files, layer_dir

        head = sniff_header(filepath) or current_fmt
        if head in ('zip', 'rar', '7z'):
            work = self._prepare_archive(filepath, head, outdir, stem)
            self._log(f'  检测到 {head.upper()} 文件头 → 改名 .{head} 后解压')
            files = self._try_passwords(work, layer_dir, pw, fmt=head, step=step_i)
            return files, layer_dir

        first = force_ext if force_ext in ('zip', 'rar', '7z') else 'zip'
        order = [first] + [x for x in ('zip', 'rar', '7z') if x != first]
        last_err = None
        work = filepath  # 初始化 work
        for fmt in order:
            if self.cancel_event.is_set():
                raise AppError(ErrorCode.CANCELLED)
            try:
                self._log(f'  文件头不是 zip/rar/7z → 强制改名 .{fmt} 尝试解压')
                work = self._prepare_archive(filepath, fmt, outdir, stem)
                files = self._try_passwords(work, layer_dir, pw, fmt=fmt, step=step_i)
                return files, layer_dir
            except AppError as e:
                if e.code == ErrorCode.CANCELLED:
                    raise
                last_err = e
                self._log(f'    .{fmt} 尝试失败: {e}')
                filepath = work
            except Exception as e:
                last_err = e
                self._log(f'    .{fmt} 尝试失败: {e}')
                filepath = work

        self._log('  三种强制格式均失败 → 深度扫描文件内部...')
        hits = deep_scan(filepath, cancel_event=self.cancel_event)
        if hits:
            for fmt, off in hits[:5]:
                self._log(f'    发现 {fmt.upper()} @ 偏移 {off} ({off/1048576:.1f} MB)')
            fmt, off = hits[0]
            with tempfile.TemporaryDirectory(prefix='.切包-', dir=outdir) as tmp:
                cut = os.path.join(tmp, f'{stem}.{fmt}')
                self._log(f'  切出真实数据: {os.path.basename(cut)}')
                split_file(filepath, cut, off, cancel_event=self.cancel_event)
                files = self._try_passwords(cut, layer_dir, pw, fmt=fmt, step=step_i)
            return files, layer_dir

        raise last_err if last_err else AppError(ErrorCode.FILE_FORMAT_UNKNOWN)

    def _prepare_archive(self, filepath, fmt, outdir, stem):
        filepath = os.path.abspath(filepath)
        cur_ext = Path(filepath).suffix.lower()
        if cur_ext == '.' + fmt.lstrip('.'):
            return filepath
        try:
            return only_change_ext(filepath, fmt)
        except AppError:
            raise
        except Exception:
            dst = unique_filepath(outdir, stem, fmt)
            try:
                self._copy_file_cancellable(filepath, dst)
            except PermissionError:
                raise AppError(ErrorCode.PERMISSION_DENIED, dst)
            except OSError as e:
                if e.errno in (13,):
                    raise AppError(ErrorCode.FILE_LOCKED, dst)
                raise
            self._log(f'  原文件被占用，复制并改名: {os.path.basename(dst)}')
            return dst

    def _try_passwords(self, archive, outdir, pw, fmt, step):
        # v3.3: 进度监控对所有引擎都生效
        #   · 命令行引擎 → 解析引擎输出的百分比
        #   · 图形界面引擎 → 按输出体积增长估算
        #   · ZIP 包 → 用中央目录里的解压后总大小做精确分母
        archive_size = 0
        try:
            archive_size = os.path.getsize(archive)
        except Exception:
            pass

        expected = estimate_uncompressed_size(archive)
        if expected > 0:
            self._log('  包内解压后总大小 %s → 进度条按精确百分比显示。'
                      % get_file_size_str(expected))

        monitor = ExtractProgressMonitor(
            archive_size=archive_size,
            outdir=outdir,
            progress_cb=self._update_file_progress,
            cancel_event=self.cancel_event,
            expected_size=expected,
            ratio_hint=float(self.settings.get('ratio_hint') or 3.0),
        )

        for p in self.passwords.candidates_for(step, pw):
            if self.cancel_event.is_set():
                raise AppError(ErrorCode.CANCELLED)
            try:
                shown = ('*' * len(p)) if p else '(无密码)'
                self._log(f'  第{step}层 尝试密码 {shown} ...')

                # v3.2: 启动进度监控
                monitor._unrar_percent = 0.0
                monitor.start()

                files = self.engine.extract(
                    archive, outdir, password=p, fmt=fmt,
                    line_cb=lambda s: self._log('    ' + s),
                    cancel_event=self.cancel_event,
                    progress_monitor=monitor)

                # v3.2: 停止进度监控
                monitor.stop()
                self.root.after(0, lambda: self.file_progress_var.set(100))
                self.root.after(0, lambda: self.file_progress_label.set('解压完成 ✓'))

                if p:
                    self.passwords.record_success(step, p)
                    self._log('  密码正确（已记入本层记忆）。')
                return files
            except AppError as e:
                monitor.stop()
                if e.code in (ErrorCode.PASSWORD_WRONG, ErrorCode.PASSWORD_ENCRYPTED,
                              ErrorCode.EXTRACT_NO_OUTPUT):
                    # v3.2: 重置文件进度条
                    self.root.after(0, lambda: self.file_progress_var.set(0))
                    self.root.after(0, lambda: self.file_progress_label.set(''))
                    continue
                if e.code == ErrorCode.CANCELLED:
                    raise
                raise
            except Exception:
                monitor.stop()
                raise
        raise AppError(ErrorCode.PASSWORD_WRONG, f'第{step}层所有密码均不正确')

    def _finish(self, res):
        self.busy = False
        self.go_btn.configure(state='normal')
        self.cancel_btn.configure(state='disabled')
        self.progress_var.set(100 if not res.get('cancelled') else self.progress_var.get())

        if res.get('cancelled'):
            self.progress_label.set('已取消')
            messagebox.showinfo('取消', f'任务已取消（已完成 {res["ok"]}/{res["total"]} 层）。')
        elif res['error']:
            self.progress_label.set('出错')
            messagebox.showerror('错误', res['error'])
        else:
            ok = res['ok']
            n = res['total']
            if ok > 0:
                self.progress_label.set('完成 ✓')
                messagebox.showinfo('完成', f'解压完成：{ok}/{n} 层成功。\n产物目录：{res["open_dir"]}')
                od = res['open_dir']
                if od and os.path.isdir(od):
                    self.root.after(400, lambda: open_folder(od))
            elif n > 0:
                self.progress_label.set('失败')
                messagebox.showwarning('未完成', '没有任何一层解压成功，请看日志。')
        self.result = None
        self.done_ev.clear()


def main():
    """程序入口：任何异常都写日志并弹窗提示，避免一打开就消失"""
    initial = None
    if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]):
        initial = sys.argv[1]

    _write_startup_probe()

    try:
        app = MainApp(initial=initial)
    except Exception:
        tb = traceback.format_exc()
        probs = diagnose_environment()
        extra = ' | '.join(probs) if probs else '未发现环境问题'
        path = write_crash_log(tb, extra)
        show_fatal(
            'MultiExtract 启动失败',
            '程序启动时发生错误，无法打开主界面。\n\n'
            '%s\n\n'
            '日志文件:\n%s' % (extra, path or '(写入失败)'))
        return 1

    try:
        app.root.mainloop()
    except Exception:
        tb = traceback.format_exc()
        path = write_crash_log(tb, '主循环异常')
        show_fatal('MultiExtract 运行出错',
                   '运行过程中发生错误。\n\n日志: %s\n\n%s'
                   % (path or '(写入失败)', tb[-600:]))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main() or 0)
