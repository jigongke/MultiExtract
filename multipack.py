"""套壳压缩 Windows desktop application."""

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


VERSION = '0.3.0'
TITLE = f'套壳压缩 · MultiPack v{VERSION}'
LABELS = {label: kind for kind, (label, _) in FORMATS.items()}
ARCHIVE_FILTER = [('MultiPack 存档', '*.multipack')]


class MultiPack:
    def __init__(self, root):
        self.root = root
        self.sources = ()
        self.destination = None
        self.draft_stem = None
        self.stop = None
        self.closing = False
        self.events = SimpleQueue()
        self.controls = []
        self.rows = []
        self.password_values = []
        self.carriers = {}
        self.state_file = last_state_path()
        self.state_timer = None
        self.source_text = tk.StringVar(value='选择要打包的文件或文件夹')
        self.destination_text = tk.StringVar(value='选择最外层文件的保存位置')
        self.output_name = tk.StringVar(value=self.suggested_stem())
        self.status = tk.StringVar(value='就绪')
        self.visible = tk.BooleanVar()
        self.count = tk.StringVar(value='4')
        self.result = None
        root.title(TITLE)
        root.geometry('820x620')
        root.minsize(670, 550)
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.build()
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
        self.open_button.configure(state='disabled')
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
        self.flush_state_save()
        stop = self.stop = Event()
        self.result = None
        self.open_button.configure(state='disabled')
        self.set_running(True)
        self.bar['value'] = 0
        self.status.set('正在检查输入…')
        mode = tuple(MODES)[self.mode.current()]
        Thread(target=self.run, args=(self.sources, layers, self.destination, stop, mode)).start()

    def run(self, inputs, layers, destination, stop, mode):
        start = time.monotonic()
        try:
            output = create_package(inputs, layers, destination, stop,
                                    lambda *args: self.events.put(('progress', args)), mode=mode)
        except Cancelled as exc:
            self.events.put(('cancelled', str(exc)))
        except (OSError, ValueError, PackError) as exc:
            self.events.put(('error', str(exc)))
        except Exception:
            self.events.put(('error', '打包发生异常，请检查输入文件和保存位置。'))
        else:
            self.events.put(('done', (output, time.monotonic() - start)))

    def set_running(self, running):
        for control, active in self.controls:
            control.configure(state='disabled' if running else active)
        self.go.configure(state='disabled' if running else 'normal')
        self.cancel_button.configure(state='normal' if running else 'disabled')

    def poll(self):
        while True:
            try:
                event, detail = self.events.get_nowait()
            except Empty:
                break
            if event == 'progress':
                if not self.stop.is_set():
                    layer, total, percent, status = detail
                    self.status.set(f'第 {layer}/{total} 层 · {status}')
                    self.bar['value'] = (100 * (layer - 1) + (percent or 0)) / total
                continue
            self.stop = None
            if self.closing:
                self.root.destroy()
                return
            self.set_running(False)
            if event == 'done':
                self.result, elapsed = detail
                self.open_button.configure(state='normal')
                self.status.set(f'打包完成 · {elapsed:.2f} 秒')
                self.bar['value'] = 100
            elif event == 'cancelled':
                self.status.set('已取消')
            else:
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
        elif messagebox.askyesno('退出', '取消当前打包并退出吗？', parent=self.root):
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
