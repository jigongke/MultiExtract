"""套壳压缩 Windows desktop application."""

from dataclasses import replace
import os
import time
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from multipack_core import (
    Cancelled, FORMATS, MODES, Layer, MP4_ENC_SUFFIX, PackError, create_package, normalize_output_stem,
    package_destination, package_stem,
)
from multipack_state import DEFAULT_LAYERS, PackState, last_state_path, load_state, save_state
from multipack_upload import (
    DEFAULT_REMOTES, TARGETS, UPLOAD_METHODS, UploadConfig, UploadError, detect_default_folders,
    load_upload_config, normalize_remote_dir, parse_server_url, save_upload_config,
    test_upload_connection, upload_config_path, upload_package, validate_upload_ready,
)


VERSION = '0.4.0'
TITLE = f'套壳压缩 · MultiPack v{VERSION}'
LABELS = {label: kind for kind, (label, _) in FORMATS.items()}
METHOD_LABELS = {label: key for key, label in UPLOAD_METHODS.items()}
ARCHIVE_FILTER = [('MultiPack 存档', '*.multipack')]


class MultiPack:
    def __init__(self, root):
        self.root = root
        self.sources = ()
        self.destination = None
        self.draft_stem = None
        self.stop = None
        self.phase = None
        self.closing = False
        self.events = SimpleQueue()
        self.controls = []
        self.rows = []
        self.password_values = []
        self.carriers = {}
        self.state_file = last_state_path()
        self.upload_file = upload_config_path()
        self.upload_config = UploadConfig()
        self.uploaded_targets = set()
        self.last_upload_failed = False
        self.state_timer = None
        self.source_text = tk.StringVar(value='选择要打包的文件或文件夹')
        self.destination_text = tk.StringVar(value='选择最外层文件的保存位置')
        self.output_name = tk.StringVar(value=self.suggested_stem())
        self.status = tk.StringVar(value='就绪')
        self.visible = tk.BooleanVar()
        self.count = tk.StringVar(value='4')
        self.auto_upload = tk.BooleanVar(value=False)
        self.upload_baidu = tk.BooleanVar(value=True)
        self.upload_mobile = tk.BooleanVar(value=True)
        self.upload_summary = tk.StringVar(value='')
        self.result = None
        root.title(TITLE)
        root.geometry('820x665')
        root.minsize(680, 590)
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.build()
        self.restore_upload_config()
        self.restore_last()
        for value in self.password_values:
            value.trace_add('write', self.schedule_state_save)
        root.after(60, self.poll)

    def add_button(self, parent, label, action):
        button = ttk.Button(parent, text=label, command=action)
        self.controls.append((button, 'normal'))
        return button

    def build(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')
        self.root.option_add('*Font', ('Microsoft YaHei UI', 10))
        self.root.configure(background='#ecf1f7')
        style.configure('Shell.TFrame', background='#ecf1f7')
        style.configure('Card.TFrame', background='#ffffff')
        style.configure('Card.TLabel', background='#ffffff', foreground='#182c46')
        style.configure('Heading.TLabel', background='#ecf1f7', foreground='#102b4c',
                        font=('Microsoft YaHei UI', 23, 'bold'))
        style.configure('Section.TLabel', background='#ffffff', foreground='#182c46',
                        font=('Microsoft YaHei UI', 11, 'bold'))
        style.configure('Hint.TLabel', background='#ffffff', foreground='#415a72')
        style.configure('Card.TCheckbutton', background='#ffffff')
        style.configure('Primary.TButton', background='#175a9b', foreground='#ffffff', padding=(17, 9))
        style.map('Primary.TButton', background=[('disabled', '#6b8095'), ('active', '#104b85')])
        style.configure('TButton', padding=(10, 6))
        style.configure('Horizontal.TProgressbar', background='#237ac2', troughcolor='#e1eaf4')

        outer = ttk.Frame(self.root, style='Shell.TFrame', padding=(23, 17))
        outer.pack(fill='both', expand=True)
        header = ttk.Frame(outer, style='Shell.TFrame')
        header.pack(fill='x', pady=(0, 9))
        ttk.Label(header, text='套壳压缩', style='Heading.TLabel').pack(side='left')
        self.add_button(header, '读取存档', self.open_archive).pack(side='right')
        self.add_button(header, '保存存档', self.save_archive).pack(side='right', padx=(0, 6))

        inputs = ttk.Frame(outer, style='Card.TFrame', padding=(14, 10))
        inputs.pack(fill='x', pady=(0, 10))
        row = ttk.Frame(inputs, style='Card.TFrame')
        row.pack(fill='x')
        ttk.Label(row, text='输入', style='Section.TLabel').pack(side='left')
        self.add_button(row, '选文件夹', self.pick_folder).pack(side='right')
        self.add_button(row, '选文件', self.pick_files).pack(side='right', padx=(0, 6))
        ttk.Label(inputs, textvariable=self.source_text, style='Hint.TLabel', wraplength=600).pack(anchor='w')

        layers = ttk.Frame(outer, style='Card.TFrame', padding=(14, 10))
        layers.pack(fill='x', pady=(0, 10))
        top = ttk.Frame(layers, style='Card.TFrame')
        top.pack(fill='x', pady=(0, 7))
        ttk.Label(top, text='打包层次', style='Section.TLabel').pack(side='left')
        count = ttk.Combobox(top, state='readonly', textvariable=self.count,
                             values=('1', '2', '3', '4', '5'), width=3)
        count.pack(side='left', padx=(10, 4))
        count.bind('<<ComboboxSelected>>', self.change_layers)
        self.controls.append((count, 'readonly'))
        ttk.Label(top, text='层，从内向外', style='Hint.TLabel').pack(side='left')
        ttk.Label(top, text='压缩模式', style='Hint.TLabel').pack(side='left', padx=(18, 5))
        self.mode = ttk.Combobox(top, state='readonly', values=tuple(MODES.values()), width=6)
        self.mode.current(0)
        self.mode.pack(side='left')
        self.mode.bind('<<ComboboxSelected>>', self.mode_changed)
        self.controls.append((self.mode, 'readonly'))
        ttk.Checkbutton(top, text='显示密码', variable=self.visible, style='Card.TCheckbutton',
                        command=self.toggle_passwords).pack(side='right')
        grid = ttk.Frame(layers, style='Card.TFrame')
        grid.pack(fill='x')
        grid.columnconfigure(2, weight=1)
        for index, kind in enumerate(DEFAULT_LAYERS):
            label = ttk.Label(grid, text=f'第 {index + 1} 层', style='Card.TLabel')
            fmt = ttk.Combobox(grid, state='readonly', width=21, values=tuple(LABELS))
            fmt.set(FORMATS[kind][0])
            fmt.bind('<<ComboboxSelected>>', self.change_layers)
            value = tk.StringVar()
            self.password_values.append(value)
            password = ttk.Entry(grid, textvariable=value, show='•')
            hint = ttk.Label(grid, style='Hint.TLabel', width=8)
            video = self.add_button(grid, '选择视频', lambda i=index: self.pick_carrier(i))
            video.configure(width=14)
            widgets = (label, fmt, password, hint, video)
            for col, widget in enumerate(widgets):
                widget.grid(row=index, column=col, sticky='ew', padx=(0, 10), pady=3)
            self.rows.append((widgets, fmt, password, hint, video))
            self.controls.extend(((fmt, 'readonly'), (password, 'normal')))
        ttk.Label(layers, text='每个 MP4 伪装层需选一段视频。ZIP 密码使用英文、数字或半角符号。',
                  style='Hint.TLabel', wraplength=600).pack(anchor='w', pady=(4, 0))

        output = ttk.Frame(outer, style='Card.TFrame', padding=(14, 9))
        output.pack(fill='x')
        output_row = ttk.Frame(output, style='Card.TFrame')
        output_row.pack(fill='x')
        self.add_button(output_row, '选择保存位置', self.pick_destination).pack(side='right')
        self.output_entry = ttk.Entry(output_row, textvariable=self.output_name, width=22)
        self.output_entry.pack(side='right', padx=(6, 6), ipady=3)
        self.output_entry.bind('<Return>', self.commit_output_name)
        self.output_entry.bind('<FocusOut>', self.commit_output_name)
        self.controls.append((self.output_entry, 'normal'))
        ttk.Label(output_row, text='文件名', style='Hint.TLabel').pack(side='right')
        ttk.Label(output_row, textvariable=self.destination_text, style='Card.TLabel',
                  wraplength=290).pack(side='left', fill='x', expand=True)
        self.name_error = ttk.Label(output, style='Card.TLabel', foreground='#a22521', wraplength=540)

        upload_row = ttk.Frame(output, style='Card.TFrame')
        upload_row.pack(fill='x', pady=(8, 0))
        self.auto_upload_box = ttk.Checkbutton(
            upload_row, text='自动上传', variable=self.auto_upload,
            style='Card.TCheckbutton', command=self.toggle_auto_upload,
        )
        self.auto_upload_box.pack(side='left')
        self.baidu_box = ttk.Checkbutton(
            upload_row, text='百度网盘', variable=self.upload_baidu,
            style='Card.TCheckbutton', command=self.toggle_upload_targets,
        )
        self.baidu_box.pack(side='left', padx=(12, 4))
        self.mobile_box = ttk.Checkbutton(
            upload_row, text='移动云盘', variable=self.upload_mobile,
            style='Card.TCheckbutton', command=self.toggle_upload_targets,
        )
        self.mobile_box.pack(side='left', padx=(4, 8))
        self.controls.append((self.auto_upload_box, 'normal'))
        ttk.Label(upload_row, textvariable=self.upload_summary, style='Hint.TLabel').pack(side='left')
        self.add_button(upload_row, '上传设置', self.open_upload_settings).pack(side='right')
        self.retry_button = ttk.Button(upload_row, text='重试上传', command=self.retry_upload, state='disabled')
        self.retry_button.pack(side='right', padx=(0, 6))

        footer = ttk.Frame(outer, style='Shell.TFrame', padding=(0, 13, 0, 0))
        footer.pack(side='bottom', fill='x')
        self.bar = ttk.Progressbar(footer, maximum=100)
        self.bar.pack(fill='x', pady=(0, 7))
        ttk.Label(footer, textvariable=self.status, style='HeadingStatus.TLabel').pack(side='left', fill='x', expand=True)
        style.configure('HeadingStatus.TLabel', background='#ecf1f7', foreground='#243f5a')
        self.go = ttk.Button(footer, text='开始打包', command=self.start, style='Primary.TButton')
        self.go.pack(side='right')
        self.cancel_button = ttk.Button(footer, text='取消', command=self.cancel, state='disabled')
        self.cancel_button.pack(side='right', padx=(0, 8))
        self.open_button = ttk.Button(footer, text='打开输出文件夹', command=self.open_output, state='disabled')
        self.open_button.pack(side='right', padx=(0, 8))
        self.refresh_layers()
        self.refresh_upload_summary()

    def restore_upload_config(self):
        try:
            config = load_upload_config(self.upload_file)
        except FileNotFoundError:
            b_dir, m_dir = detect_default_folders()
            self.upload_config = replace(self.upload_config, baidu_folder=b_dir, mobile_folder=m_dir)
            self.sync_upload_widgets()
            return
        except (OSError, ValueError):
            self.status.set('无法恢复上传设置，已使用默认项')
            self.sync_upload_widgets()
            return
        self.upload_config = config
        self.sync_upload_widgets()

    def sync_upload_widgets(self):
        self.auto_upload.set(self.upload_config.auto_upload)
        self.upload_baidu.set(self.upload_config.baidu_enabled)
        self.upload_mobile.set(self.upload_config.mobile_enabled)
        sub_state = 'normal' if (self.stop is None and self.upload_config.auto_upload) else 'disabled'
        self.baidu_box.configure(state=sub_state)
        self.mobile_box.configure(state=sub_state)
        self.refresh_upload_summary()

    def persist_upload_config(self):
        try:
            save_upload_config(self.upload_config, self.upload_file)
        except (OSError, ValueError) as exc:
            if self.stop is None:
                self.status.set(f'无法保存上传设置：{exc}')

    def toggle_auto_upload(self):
        enabled = bool(self.auto_upload.get())
        baidu_on = bool(self.upload_baidu.get())
        mobile_on = bool(self.upload_mobile.get())
        b_folder = self.upload_config.baidu_folder
        m_folder = self.upload_config.mobile_folder
        if enabled:
            if not baidu_on and not mobile_on:
                baidu_on = True
                mobile_on = True
            if self.upload_config.method == 'folder' and (b_folder is None or m_folder is None):
                det_b, det_m = detect_default_folders()
                b_folder = b_folder or det_b
                m_folder = m_folder or det_m
        self.upload_config = replace(
            self.upload_config,
            auto_upload=enabled,
            baidu_enabled=baidu_on,
            mobile_enabled=mobile_on,
            baidu_folder=b_folder,
            mobile_folder=m_folder,
        )
        self.persist_upload_config()
        self.sync_upload_widgets()
        self.refresh_retry_button()
        if enabled:
            names = '、'.join(TARGETS[k] for k in self.upload_config.active_targets())
            self.status.set(f'已开启自动上传（默认上传至：{names}）')
        else:
            self.status.set('已关闭自动上传')

    def toggle_upload_targets(self):
        baidu_on = bool(self.upload_baidu.get())
        mobile_on = bool(self.upload_mobile.get())
        auto_on = bool(self.auto_upload.get()) and (baidu_on or mobile_on)
        self.upload_config = replace(
            self.upload_config,
            auto_upload=auto_on,
            baidu_enabled=baidu_on,
            mobile_enabled=mobile_on,
        )
        self.persist_upload_config()
        self.sync_upload_widgets()
        self.refresh_retry_button()

    def refresh_upload_summary(self):
        method_label = UPLOAD_METHODS[self.upload_config.method]
        if self.upload_config.active_targets():
            self.upload_summary.set(f'· {method_label}')
        else:
            self.upload_summary.set(f'（未开启 · {method_label}）')

    def pending_upload_targets(self):
        if self.result is None or not self.result.is_file():
            return ()
        return tuple(t for t in self.upload_config.active_targets() if t not in self.uploaded_targets)

    def refresh_retry_button(self):
        pending = self.pending_upload_targets()
        if self.stop is None and pending:
            self.retry_button.configure(
                state='normal',
                text='重试上传' if self.last_upload_failed else '上传当前成品',
            )
        else:
            self.retry_button.configure(state='disabled', text='重试上传')

    def open_upload_settings(self):
        if self.stop is not None:
            return
        dialog = tk.Toplevel(self.root)
        dialog.title('网盘自动上传设置')
        dialog.configure(background='#ecf1f7')
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        cfg = self.upload_config
        det_b, det_m = detect_default_folders()
        init_b = cfg.baidu_folder or det_b
        init_m = cfg.mobile_folder or det_m
        method_var = tk.StringVar(value=UPLOAD_METHODS[cfg.method])
        baidu_dir_var = tk.StringVar(value=str(init_b) if init_b else '')
        mobile_dir_var = tk.StringVar(value=str(init_m) if init_m else '')
        url_var = tk.StringVar(value=cfg.server_url or 'http://127.0.0.1:5244')
        user_var = tk.StringVar(value=cfg.username)
        secret_var = tk.StringVar(value=cfg.secret)
        show_secret = tk.BooleanVar(value=False)
        baidu_remote_var = tk.StringVar(value=cfg.baidu_remote)
        mobile_remote_var = tk.StringVar(value=cfg.mobile_remote)
        as_task_var = tk.BooleanVar(value=cfg.as_task)
        probe_text = tk.StringVar(value='')

        wrap = ttk.Frame(dialog, style='Shell.TFrame', padding=(18, 15))
        wrap.pack(fill='both', expand=True)

        card = ttk.Frame(wrap, style='Card.TFrame', padding=(15, 12))
        card.pack(fill='x')

        mode_row = ttk.Frame(card, style='Card.TFrame')
        mode_row.pack(fill='x', pady=(0, 10))
        ttk.Label(mode_row, text='上传通道', style='Section.TLabel').pack(side='left')
        method_box = ttk.Combobox(mode_row, state='readonly', textvariable=method_var,
                                  values=tuple(METHOD_LABELS), width=24)
        method_box.pack(side='left', padx=(12, 0))

        folder_panel = ttk.Frame(card, style='Card.TFrame')
        remote_panel = ttk.Frame(card, style='Card.TFrame')

        def pick_dir(var, title):
            chosen = filedialog.askdirectory(parent=dialog, title=title, initialdir=var.get() or None)
            if chosen:
                var.set(str(Path(chosen)))

        folder_panel.columnconfigure(1, weight=1)
        ttk.Label(folder_panel, text='百度网盘备份目录', style='Card.TLabel').grid(row=0, column=0, sticky='w', pady=4)
        ttk.Entry(folder_panel, textvariable=baidu_dir_var, width=42).grid(row=0, column=1, sticky='ew', padx=(10, 6), pady=4)
        ttk.Button(folder_panel, text='浏览',
                   command=lambda: pick_dir(baidu_dir_var, '选择百度网盘自动备份目录')).grid(row=0, column=2, pady=4)

        ttk.Label(folder_panel, text='移动云盘备份目录', style='Card.TLabel').grid(row=1, column=0, sticky='w', pady=4)
        ttk.Entry(folder_panel, textvariable=mobile_dir_var, width=42).grid(row=1, column=1, sticky='ew', padx=(10, 6), pady=4)
        ttk.Button(folder_panel, text='浏览',
                   command=lambda: pick_dir(mobile_dir_var, '选择中国移动云盘自动备份目录')).grid(row=1, column=2, pady=4)

        ttk.Label(
            folder_panel,
            text='说明：请在百度网盘 / 移动云盘 PC 客户端开启「自动备份」并指向对应目录。\n'
                 '同盘采用 NTFS 硬链接秒级投递且不额外占用空间；跨盘写完校验后原子移入，防止抢传半成品。',
            style='Hint.TLabel',
            wraplength=540,
            justify='left',
        ).grid(row=2, column=0, columnspan=3, sticky='w', pady=(8, 2))

        remote_panel.columnconfigure(1, weight=1)
        ttk.Label(remote_panel, text='服务地址', style='Card.TLabel').grid(row=0, column=0, sticky='w', pady=4)
        ttk.Entry(remote_panel, textvariable=url_var, width=44).grid(row=0, column=1, columnspan=2, sticky='ew', padx=(10, 0), pady=4)

        ttk.Label(remote_panel, text='用户名', style='Card.TLabel').grid(row=1, column=0, sticky='w', pady=4)
        user_entry = ttk.Entry(remote_panel, textvariable=user_var, width=26)
        user_entry.grid(row=1, column=1, sticky='ew', padx=(10, 6), pady=4)
        user_hint = ttk.Label(remote_panel, text='填令牌时可留空', style='Hint.TLabel')
        user_hint.grid(row=1, column=2, sticky='w', pady=4)

        secret_label = ttk.Label(remote_panel, text='令牌 / 密码', style='Card.TLabel')
        secret_label.grid(row=2, column=0, sticky='w', pady=4)
        secret_entry = ttk.Entry(remote_panel, textvariable=secret_var, show='•', width=34)
        secret_entry.grid(row=2, column=1, sticky='ew', padx=(10, 6), pady=4)
        ttk.Checkbutton(
            remote_panel, text='显示', variable=show_secret, style='Card.TCheckbutton',
            command=lambda: secret_entry.configure(show='' if show_secret.get() else '•'),
        ).grid(row=2, column=2, sticky='w', pady=4)

        ttk.Label(remote_panel, text='百度网盘远端路径', style='Card.TLabel').grid(row=3, column=0, sticky='w', pady=4)
        ttk.Entry(remote_panel, textvariable=baidu_remote_var, width=44).grid(row=3, column=1, columnspan=2, sticky='ew', padx=(10, 0), pady=4)

        ttk.Label(remote_panel, text='移动云盘远端路径', style='Card.TLabel').grid(row=4, column=0, sticky='w', pady=4)
        ttk.Entry(remote_panel, textvariable=mobile_remote_var, width=44).grid(row=4, column=1, columnspan=2, sticky='ew', padx=(10, 0), pady=4)

        as_task_box = ttk.Checkbutton(
            remote_panel,
            text='交由 OpenList 后台异步上传（As-Task，适合局域网 NAS 挂机）',
            variable=as_task_var,
            style='Card.TCheckbutton',
        )
        as_task_box.grid(row=5, column=0, columnspan=3, sticky='w', pady=(6, 2))

        def switch_panel(*_):
            method = METHOD_LABELS[method_var.get()]
            probe_text.set('')
            if method == 'folder':
                remote_panel.pack_forget()
                folder_panel.pack(fill='x')
            else:
                folder_panel.pack_forget()
                remote_panel.pack(fill='x')
                if method == 'openlist':
                    secret_label.configure(text='令牌 / 密码')
                    user_hint.configure(text='填令牌时可留空')
                    as_task_box.grid()
                else:
                    secret_label.configure(text='密码')
                    user_hint.configure(text='Basic 认证')
                    as_task_box.grid_remove()

        method_box.bind('<<ComboboxSelected>>', switch_panel)
        switch_panel()

        probe_label = ttk.Label(wrap, textvariable=probe_text, style='HeadingStatus.TLabel', wraplength=560)
        probe_label.pack(anchor='w', pady=(8, 0))

        actions = ttk.Frame(wrap, style='Shell.TFrame')
        actions.pack(fill='x', pady=(10, 0))

        def build_draft():
            method = METHOD_LABELS[method_var.get()]
            b_dir_raw = baidu_dir_var.get().strip()
            m_dir_raw = mobile_dir_var.get().strip()
            b_dir = Path(b_dir_raw) if b_dir_raw else None
            m_dir = Path(m_dir_raw) if m_dir_raw else None
            if b_dir is not None and not b_dir.is_absolute():
                raise ValueError('百度网盘备份目录必须为完整绝对路径。')
            if m_dir is not None and not m_dir.is_absolute():
                raise ValueError('移动云盘备份目录必须为完整绝对路径。')
            raw_url = url_var.get().strip().rstrip('/')
            if method != 'folder' or raw_url:
                if method != 'folder':
                    parse_server_url(raw_url)
                elif raw_url:
                    try:
                        parse_server_url(raw_url)
                    except ValueError:
                        raw_url = cfg.server_url
            b_remote = normalize_remote_dir(baidu_remote_var.get() or DEFAULT_REMOTES['baidu'], label='百度网盘远端路径')
            m_remote = normalize_remote_dir(mobile_remote_var.get() or DEFAULT_REMOTES['mobile'], label='移动云盘远端路径')
            return UploadConfig(
                method=method,
                auto_upload=bool(self.auto_upload.get()),
                baidu_enabled=bool(self.upload_baidu.get()),
                mobile_enabled=bool(self.upload_mobile.get()),
                baidu_folder=b_dir,
                mobile_folder=m_dir,
                server_url=raw_url if method != 'folder' else cfg.server_url,
                username=user_var.get().strip(),
                secret=secret_var.get(),
                baidu_remote=b_remote,
                mobile_remote=m_remote,
                as_task=bool(as_task_var.get()),
            )

        test_btn = ttk.Button(actions, text='测试连接')
        test_btn.pack(side='left')

        def run_probe():
            try:
                draft = build_draft()
            except ValueError as exc:
                probe_label.configure(foreground='#a22521')
                probe_text.set(str(exc))
                return
            test_btn.configure(state='disabled')
            probe_label.configure(foreground='#243f5a')
            probe_text.set('正在检测配置与连接…')

            def worker():
                try:
                    targets = draft.selected_targets() or None
                    msg = test_upload_connection(draft, targets=targets)
                    ok = True
                except (OSError, ValueError, UploadError) as exc:
                    msg = str(exc)
                    ok = False
                if dialog.winfo_exists():
                    dialog.after(0, lambda: finish_probe(ok, msg))

            def finish_probe(ok, msg):
                if not dialog.winfo_exists():
                    return
                test_btn.configure(state='normal')
                probe_label.configure(foreground='#15693b' if ok else '#a22521')
                probe_text.set(('✓ ' if ok else '× ') + msg)

            Thread(target=worker, daemon=True).start()

        test_btn.configure(command=run_probe)

        def save_dialog():
            try:
                draft = build_draft()
                if draft.active_targets():
                    validate_upload_ready(draft, self.destination)
                save_upload_config(draft, self.upload_file)
            except (OSError, ValueError) as exc:
                messagebox.showwarning('上传设置无效', str(exc), parent=dialog)
                return
            self.upload_config = draft
            self.refresh_upload_summary()
            self.refresh_retry_button()
            self.status.set('上传设置已加密保存')
            dialog.destroy()

        ttk.Button(actions, text='保存', style='Primary.TButton', command=save_dialog).pack(side='right')
        ttk.Button(actions, text='取消', command=dialog.destroy).pack(side='right', padx=(0, 8))

        dialog.update_idletasks()
        x = self.root.winfo_rootx() + max(20, (self.root.winfo_width() - dialog.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(20, (self.root.winfo_height() - dialog.winfo_height()) // 2)
        dialog.geometry(f'+{x}+{y}')

    def mode_changed(self, _event):
        self.status.set(('智能 · 难压缩的大文件仅存储', '极速 · 仅存储，文件可能更大',
                         '标准 · 沿用原压缩级别')[self.mode.current()])
        self.schedule_state_save()

    def configuration(self):
        layers = tuple(Layer(LABELS[fmt.get()], password.get(), self.carriers.get(index))
                       for index, (_, fmt, password, _, _) in enumerate(self.rows))
        return PackState(int(self.count.get()), layers, self.sources, self.destination, self.draft_stem,
                         tuple(MODES)[self.mode.current()])

    def apply_configuration(self, state):
        self.count.set(str(state.count))
        self.mode.set(MODES[state.mode])
        self.sources = state.sources
        self.destination = state.destination
        self.draft_stem = state.draft_stem
        self.visible.set(False)
        self.toggle_passwords()
        for index, layer in enumerate(state.layers):
            self.rows[index][1].set(FORMATS[layer.kind][0])
            self.password_values[index].set(layer.password)
            self.set_carrier(index, layer.carrier)
        self.refresh_sources()
        self.refresh_layers()
        self.output_name.set(self.suggested_stem())
        self.name_error.pack_forget()

    def restore_last(self):
        try:
            state = load_state(self.state_file)
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            self.status.set('无法恢复上次配置')
            return
        self.apply_configuration(state)
        if self.destination != state.destination:
            self.schedule_state_save()
        self.status.set('已恢复上次配置')

    def schedule_state_save(self, *_):
        if self.state_timer is not None:
            self.root.after_cancel(self.state_timer)
        self.state_timer = self.root.after(500, self.save_last)

    def save_last(self):
        self.state_timer = None
        try:
            save_state(self.state_file, self.configuration())
        except (OSError, ValueError):
            if self.stop is None:
                self.status.set('无法保存上次配置')

    def save_archive(self):
        if not self.commit_output_name():
            self.output_entry.focus_set()
            return
        filename = filedialog.asksaveasfilename(parent=self.root, title='保存配置存档',
                                               defaultextension='.multipack', filetypes=ARCHIVE_FILTER,
                                               initialfile='MultiPack-配置.multipack')
        if not filename:
            return
        try:
            save_state(Path(filename), self.configuration())
        except (OSError, ValueError) as exc:
            messagebox.showerror('保存存档失败', str(exc), parent=self.root)
        else:
            self.status.set('配置存档已保存')

    def open_archive(self):
        filename = filedialog.askopenfilename(parent=self.root, title='读取配置存档', filetypes=ARCHIVE_FILTER)
        if not filename:
            return
        try:
            state = load_state(Path(filename))
        except (OSError, ValueError):
            messagebox.showerror('读取存档失败', '请确认存档完整，且由当前 Windows 账户保存。', parent=self.root)
            return
        self.apply_configuration(state)
        self.schedule_state_save()
        self.result = None
        self.uploaded_targets.clear()
        self.last_upload_failed = False
        self.open_button.configure(state='disabled')
        self.refresh_retry_button()
        self.bar['value'] = 0
        self.status.set('已读取配置存档')

    def pick_files(self):
        paths = filedialog.askopenfilenames(parent=self.root, title='选择要打包的文件')
        if paths:
            self.set_sources(paths)

    def pick_folder(self):
        path = filedialog.askdirectory(parent=self.root, title='选择要打包的文件夹')
        if path:
            self.set_sources((path,))

    def set_sources(self, paths):
        valid_name = self.commit_output_name()
        self.sources = tuple(map(Path, paths))
        self.refresh_sources()
        if valid_name:
            self.output_name.set(self.suggested_stem())
        self.schedule_state_save()

    def refresh_sources(self):
        names = '、'.join(path.name for path in self.sources[:3])
        if len(self.sources) > 3:
            names += f' 等 {len(self.sources)} 项'
        self.source_text.set(names or '选择要打包的文件或文件夹')
        self.go.configure(state='normal' if self.sources else 'disabled')

    def extension(self):
        kinds = [LABELS[fmt.get()] for _, fmt, _, _, _ in self.rows[:int(self.count.get())]]
        if kinds[-2:] == ['mp4', 'enc']:
            return MP4_ENC_SUFFIX
        return '.' + FORMATS[kinds[-1]][1]

    def refresh_layers(self):
        count = int(self.count.get())
        for index, (widgets, fmt, _, hint, video) in enumerate(self.rows):
            kind = LABELS[fmt.get()]
            for widget in widgets:
                if index < count and (widget is not video or kind == 'mp4'):
                    widget.grid()
                else:
                    widget.grid_remove()
            hint.configure(text='密码必填' if kind == 'enc' else '密码可选')
        if self.destination is not None:
            self.destination = package_destination(self.destination, self.extension())
        self.refresh_destination_label()
        self.go.configure(state='normal' if self.sources else 'disabled')

    def change_layers(self, _event):
        self.refresh_layers()
        self.schedule_state_save()

    def toggle_passwords(self):
        for _, _, password, _, _ in self.rows:
            password.configure(show='' if self.visible.get() else '•')

    def pick_carrier(self, index):
        path = filedialog.askopenfilename(parent=self.root, title=f'选择第 {index + 1} 层的 MP4 伪装视频',
                                          filetypes=[('MP4 视频', '*.mp4')])
        if path:
            self.set_carrier(index, Path(path))
            self.schedule_state_save()

    def set_carrier(self, index, path):
        if path is None:
            self.carriers.pop(index, None)
            label = '选择视频'
        else:
            self.carriers[index] = path
            label = path.name
        self.rows[index][4].configure(text=label if len(label) <= 14 else label[:11] + '…')

    def suggested_stem(self):
        if self.destination is not None:
            return package_stem(self.destination)
        if self.draft_stem is not None:
            return self.draft_stem
        if not self.sources:
            return '压缩包'
        source = self.sources[0]
        name = (source.name if source.is_dir() else package_stem(Path(source.stem))) or '压缩包'
        return f'{name}-套壳'

    def refresh_destination_label(self):
        if self.destination is not None:
            text = str(self.destination)
        elif self.draft_stem is not None:
            text = f'{self.draft_stem}{self.extension()}（请选择保存位置）'
        else:
            text = '选择最外层文件的保存位置'
        self.destination_text.set(text)

    def commit_output_name(self, _event=None):
        try:
            stem = normalize_output_stem(self.output_name.get())
        except ValueError as exc:
            self.name_error.configure(text=str(exc))
            self.name_error.pack(anchor='e', pady=(5, 0))
            return False
        self.name_error.pack_forget()
        if self.output_name.get() != stem:
            self.output_name.set(stem)
        if stem == self.suggested_stem():
            return True
        if self.destination is None:
            self.draft_stem = stem
        else:
            self.destination = self.destination.with_name(stem + self.extension())
        self.refresh_destination_label()
        self.schedule_state_save()
        return True

    def pick_destination(self):
        if not self.commit_output_name():
            self.output_entry.focus_set()
            return False
        ext = self.extension()
        if self.destination is None:
            folder = self.sources[0].parent if self.sources else Path.cwd()
            initial = folder / (self.suggested_stem() + ext)
        else:
            initial = self.destination
        path = filedialog.asksaveasfilename(parent=self.root, title='保存打包结果',
                                           initialfile=initial.name, defaultextension=ext,
                                           initialdir=initial.parent, filetypes=[('最外层文件', '*' + ext)])
        if path:
            self.destination = package_destination(Path(path), ext)
            self.draft_stem = None
            self.output_name.set(self.suggested_stem())
            self.refresh_destination_label()
            self.schedule_state_save()
        return bool(path)

    def start(self):
        if self.stop is not None or not self.sources:
            return
        if not self.commit_output_name():
            self.output_entry.focus_set()
            return
        if self.destination is None or os.path.lexists(self.destination):
            if not self.pick_destination():
                return
        layers = [Layer(LABELS[fmt.get()], pwd.get(), self.carriers.get(index))
                  for index, (_, fmt, pwd, _, _) in enumerate(self.rows[:int(self.count.get())])]
        if any(layer.kind == 'enc' and not layer.password for layer in layers):
            messagebox.showwarning('缺少密码', '请填写所有 ENC 层的密码。', parent=self.root)
            return
        missing = [str(i) for i, layer in enumerate(layers, 1)
                   if layer.kind == 'mp4' and layer.carrier is None]
        if missing:
            messagebox.showwarning('缺少伪装视频', f'请选择第 {"、".join(missing)} 层的伪装视频。', parent=self.root)
            return

        upload_cfg = self.upload_config
        if upload_cfg.active_targets():
            try:
                validate_upload_ready(upload_cfg, self.destination)
            except ValueError as exc:
                messagebox.showwarning('请先完成上传设置', str(exc), parent=self.root)
                self.open_upload_settings()
                return

        self.flush_state_save()
        stop = self.stop = Event()
        self.phase = 'pack'
        self.result = None
        self.uploaded_targets.clear()
        self.last_upload_failed = False
        self.open_button.configure(state='disabled')
        self.set_running(True)
        self.bar['value'] = 0
        self.status.set('正在检查输入…')
        mode = tuple(MODES)[self.mode.current()]
        Thread(target=self.run, args=(self.sources, layers, self.destination, stop, mode, upload_cfg)).start()

    def retry_upload(self):
        if self.stop is not None or self.result is None or not self.result.is_file():
            return
        targets = self.pending_upload_targets()
        if not targets:
            return
        upload_cfg = self.upload_config
        try:
            validate_upload_ready(upload_cfg, self.result, targets=targets)
        except ValueError as exc:
            messagebox.showwarning('请先完成上传设置', str(exc), parent=self.root)
            self.open_upload_settings()
            return
        stop = self.stop = Event()
        self.phase = 'upload'
        self.last_upload_failed = False
        self.set_running(True)
        self.bar['value'] = 0
        self.status.set('正在准备上传…')
        Thread(target=self.run_upload_only, args=(self.result, upload_cfg, targets, stop)).start()

    def run(self, inputs, layers, destination, stop, mode, upload_cfg):
        start = time.monotonic()
        try:
            output = create_package(inputs, layers, destination, stop,
                                    lambda *args: self.events.put(('progress', args)), mode=mode)
        except Cancelled as exc:
            self.events.put(('cancelled', str(exc)))
            return
        except (OSError, ValueError, PackError) as exc:
            self.events.put(('error', str(exc)))
            return
        except Exception:
            self.events.put(('error', '打包发生异常，请检查输入文件和保存位置。'))
            return

        pack_elapsed = time.monotonic() - start
        targets = upload_cfg.active_targets()
        self.events.put(('packed', (output, pack_elapsed, bool(targets))))
        if not targets:
            self.events.put(('done', (output, pack_elapsed, ())))
            return
        self._execute_upload(output, upload_cfg, targets, stop, start)

    def run_upload_only(self, output, upload_cfg, targets, stop):
        self._execute_upload(output, upload_cfg, targets, stop, time.monotonic())

    def _execute_upload(self, output, upload_cfg, targets, stop, started_at):
        try:
            done = upload_package(
                output, upload_cfg, stop,
                lambda *args: self.events.put(('upload_progress', args)),
                targets=targets,
            )
        except Cancelled as exc:
            self.events.put(('upload_cancelled', getattr(exc, 'completed', ())))
        except UploadError as exc:
            self.events.put(('upload_error', (str(exc), exc.completed)))
        except Exception as exc:
            self.events.put(('upload_error', (f'上传发生异常：{exc}', ())))
        else:
            self.events.put(('done', (output, time.monotonic() - started_at, done)))

    def set_running(self, running):
        for control, active in self.controls:
            control.configure(state='disabled' if running else active)
        sub_state = 'disabled' if (running or not self.upload_config.auto_upload) else 'normal'
        self.baidu_box.configure(state=sub_state)
        self.mobile_box.configure(state=sub_state)
        self.go.configure(state='disabled' if running else 'normal')
        self.cancel_button.configure(state='normal' if running else 'disabled')
        if running:
            self.retry_button.configure(state='disabled')
        else:
            self.refresh_retry_button()

    def poll(self):
        while True:
            try:
                event, detail = self.events.get_nowait()
            except Empty:
                break
            if event == 'progress':
                if self.stop is not None and not self.stop.is_set():
                    layer, total, percent, status = detail
                    self.status.set(f'第 {layer}/{total} 层 · {status}')
                    self.bar['value'] = (100 * (layer - 1) + (percent or 0)) / total
                continue
            if event == 'packed':
                output, elapsed, has_upload = detail
                self.result = output
                self.open_button.configure(state='normal')
                if has_upload:
                    self.phase = 'upload'
                    self.bar['value'] = 0
                    self.status.set(f'打包完成（{elapsed:.2f} 秒），正在开始上传…')
                continue
            if event == 'upload_progress':
                if self.stop is not None and not self.stop.is_set():
                    idx, total, percent, status = detail
                    self.status.set(f'上传 {idx}/{total} · {status}')
                    self.bar['value'] = (100 * (idx - 1) + (percent or 0)) / total
                continue

            self.stop = None
            self.phase = None
            if self.closing:
                self.root.destroy()
                return
            if event == 'done':
                self.result, elapsed, uploaded = detail
                self.uploaded_targets.update(uploaded)
                self.last_upload_failed = False
                self.set_running(False)
                self.open_button.configure(state='normal')
                if self.uploaded_targets:
                    names = '、'.join(TARGETS[k] for k in ('baidu', 'mobile') if k in self.uploaded_targets)
                    self.status.set(f'打包并已上传（{names}） · {elapsed:.2f} 秒')
                else:
                    self.status.set(f'打包完成 · {elapsed:.2f} 秒')
                self.bar['value'] = 100
            elif event == 'upload_cancelled':
                self.uploaded_targets.update(detail)
                self.last_upload_failed = True
                self.set_running(False)
                self.status.set('打包已完成 · 上传已取消，可点「重试上传」')
            elif event == 'upload_error':
                message, completed = detail
                self.uploaded_targets.update(completed)
                self.last_upload_failed = True
                self.set_running(False)
                self.status.set('打包已完成 · 上传失败，可点「重试上传」')
                messagebox.showerror(
                    '网盘上传未完成',
                    f'打包成品已保存在本地：\n{self.result}\n\n{message}',
                    parent=self.root,
                )
            elif event == 'cancelled':
                self.set_running(False)
                self.status.set('已取消')
            else:
                self.set_running(False)
                self.status.set('打包失败')
                messagebox.showerror('打包失败', detail, parent=self.root)
        self.root.after(60, self.poll)

    def cancel(self):
        if self.stop is not None:
            self.stop.set()
            self.cancel_button.configure(state='disabled')
            self.status.set('正在取消…')

    def open_output(self):
        if self.result:
            try:
                os.startfile(self.result.parent)
            except OSError as exc:
                messagebox.showerror('无法打开文件夹', str(exc), parent=self.root)

    def close(self):
        if self.stop is None:
            self.commit_output_name()
            self.flush_state_save()
            self.root.destroy()
        else:
            prompt = '取消当前上传并退出吗？（已生成的本地打包文件会保留）' if self.phase == 'upload' else '取消当前打包并退出吗？'
            if messagebox.askyesno('退出', prompt, parent=self.root):
                self.flush_state_save()
                self.closing = True
                self.cancel()

    def flush_state_save(self):
        if self.state_timer is not None:
            self.root.after_cancel(self.state_timer)
            self.save_last()


if __name__ == '__main__':
    root = tk.Tk()
    MultiPack(root)
    root.mainloop()
