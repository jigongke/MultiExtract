"""Main workspace widgets for MultiExtract."""
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk


def apply_style(app):
    palette = app.appearance.palette()
    appearance = app.appearance
    style = ttk.Style(app.root)
    background = palette["base"]
    panel = palette["panel"]
    accent = palette["accent"]
    ink = palette["fg"]
    muted = palette["muted"]
    style.configure("WorkspaceRail.TFrame", background=panel)
    style.configure("WorkspaceRail.TLabel", background=panel, foreground=muted)
    style.configure("WorkspaceTitle.TLabel", background=background, foreground=ink,
                    font=appearance.ui_font(9, True))
    style.configure("WorkspaceBrand.TLabel", background=panel, foreground=accent,
                    font=appearance.ui_font(3, True))
    style.configure("WorkspaceCard.TFrame", background=panel, borderwidth=1, relief="solid")
    style.configure("WorkspaceCard.TLabel", background=panel, foreground=muted)
    style.configure("WorkspaceAction.TButton", padding=(11, 7), borderwidth=0,
                    relief="flat", background=panel, lightcolor=panel, darkcolor=panel)
    style.configure("WorkspaceHistory.TButton", padding=(10, 7), anchor="w",
                    borderwidth=0, background=panel, lightcolor=panel, darkcolor=panel)
    style.configure("WorkspaceSelected.TButton", padding=(10, 7), anchor="w",
                    borderwidth=0, background=palette["select_bg"],
                    foreground=palette["select_fg"])
    style.configure("WorkspacePrimary.TButton", padding=(14, 8),
                    font=appearance.ui_font(0, True), borderwidth=0,
                    background=accent, lightcolor=accent, darkcolor=accent,
                    foreground=palette["accent_fg"])
    style.map("WorkspacePrimary.TButton",
              foreground=[("disabled", muted), ("!disabled", palette["accent_fg"])])
    install_button_background(app, style, palette)


def install_button_background(app, style, palette):
    """Scale the center of each capsule, leaving the rounded ends intact."""
    try:
        from PIL import Image, ImageDraw, ImageTk
    except ImportError:
        return
    key = (style.theme_use(), palette["accent"], palette["button_bg"], palette["select_fg"])
    if getattr(app, "_workspace_button_palette", None) == key:
        return
    colors = (palette["accent"], palette["button_bg"], palette["select_fg"])
    graphics = []
    for color in colors:
        image = Image.new("RGBA", (38, 34))
        ImageDraw.Draw(image).rounded_rectangle((0, 0, 37, 33), radius=16, fill=color)
        graphics.append(ImageTk.PhotoImage(image, master=app.root))
    # ttk retains the registered image references for the life of the Tcl interpreter.
    # Paste subsequent palette edits into those same images.
    theme = style.theme_use()
    if not hasattr(app, "_workspace_button_images"):
        app._workspace_button_images = {}
    existing = app._workspace_button_images.get(theme)
    if existing is None:
        style.element_create("Workspace.capsule", "image", graphics[0],
                             ("disabled", graphics[1]), ("active", graphics[2]),
                             border=16, sticky="nsew")
        style.layout("WorkspacePrimary.TButton", [
            ("Workspace.capsule", {"sticky": "nsew", "children": [
                ("Button.focus", {"sticky": "nsew", "children": [
                    ("Button.padding", {"sticky": "nsew", "children": [
                        ("Button.label", {"sticky": "nsew"})
                    ]})
                ]})
            ]})
        ])
        app._workspace_button_images[theme] = graphics
    else:
        for current, replacement in zip(existing, graphics):
            app.root.tk.call(str(current), "copy", str(replacement), "-compositingrule", "set")
    app._workspace_button_palette = key


def action(parent, label, command, style="WorkspaceAction.TButton"):
    return ttk.Button(parent, text=label, command=command, style=style)


class Workspace:
    def __init__(self, app, scroll_type, fit_label, layer_choices, open_folder):
        self.app = app
        self.fit_label = fit_label
        self.layer_choices = layer_choices
        self.open_folder = open_folder
        self.open_layers = set()
        self.traces = []
        self.top = ttk.Frame(app.root)
        app.top = self.top
        self.top.pack(fill="both", expand=True)
        self.top.bind("<Destroy>", self.remove_traces, add="+")
        self.history_controls = []
        self.layer_controls = []
        self.source_title = tk.StringVar(master=app.root)
        self.result_path = tk.StringVar(master=app.root)
        self.build_rail()
        self.build_content(scroll_type)
        self.build_controls()
        self.build_layers()
        self.show_source()
        self.progress_changed()
        for variable, callback in ((app.file_var, self.show_source),
                                   (app.progress_label, self.progress_changed)):
            self.traces.append((variable, variable.trace_add("write", callback)))

    def build_rail(self):
        app = self.app
        rail = ttk.Frame(self.top, style="WorkspaceRail.TFrame", padding=(14, 15))
        rail.pack(side="left", fill="y")
        ttk.Label(rail, text="MultiExtract", style="WorkspaceBrand.TLabel").pack(anchor="w")
        ttk.Label(rail, text="多层解压工具", style="WorkspaceRail.TLabel").pack(
            anchor="w", pady=(1, 20))
        self.choose = action(rail, "＋  新建任务", app._browse_file)
        self.choose.pack(fill="x")
        ttk.Label(rail, text="本次任务记录", style="WorkspaceRail.TLabel").pack(
            anchor="w", pady=(20, 6))
        self.history = ttk.Frame(rail, style="WorkspaceRail.TFrame")
        self.history.pack(fill="x")
        footer = ttk.Frame(rail, style="WorkspaceRail.TFrame")
        footer.pack(side="bottom", fill="x")
        action(footer, "设置", app.open_settings).pack(fill="x", pady=(0, 3))
        action(footer, "迷你模式", app.toggle_layout_mode).pack(fill="x")

    def build_content(self, scroll_type):
        app = self.app
        main = ttk.Frame(self.top, padding=(13, 0, 0, 0))
        main.pack(side="left", fill="both", expand=True)
        self.main = main
        header = ttk.Frame(main, padding=(9, 10))
        header.pack(fill="x")
        ttk.Label(header, text="解压工作区", style="Step.TLabel").pack(side="left")
        action(header, "任务日志", self.toggle_logs).pack(side="right")
        action(header, "解压引擎", app.open_engine_picker).pack(side="right", padx=4)
        ttk.Separator(main).pack(fill="x")

        # The footer is allocated first so the controls stay visible in a short window.
        self.footer = ttk.Frame(main, padding=(12, 8))
        self.footer.pack(side="bottom", fill="x")
        self.scroll = scroll_type(main, bg=app._theme_bg())
        self.scroll.pack(fill="both", expand=True)
        app._body_scroll = self.scroll
        body = ttk.Frame(self.scroll.inner, padding=(15, 13))
        body.pack(fill="both", expand=True)
        self.title = self.fit_label(body, var=self.source_title, chars=30,
                                    style="WorkspaceTitle.TLabel")
        self.title.pack(fill="x")
        label = self.fit_label(body, var=app.engine_state, chars=42, style="Hint.TLabel")
        label.pack(fill="x", pady=(2, 9))
        app.engine_state_label = label

        app._mk_progress_bars(body)
        ttk.Label(body, text="解压过程", style="Step.TLabel").pack(anchor="w", pady=(15, 3))
        app.steps_frame = ttk.Frame(body)
        app.steps_frame.pack(fill="x")
        self.result_frame = ttk.Frame(body, style="WorkspaceCard.TFrame", padding=8)
        self.result_text = self.fit_label(self.result_frame, var=self.result_path, chars=44, style="WorkspaceCard.TLabel")
        self.result_text.pack(side="left", fill="x", expand=True)
        action(self.result_frame, "打开结果", self.open_result).pack(side="right")
        self.logs = ttk.Frame(body)
        log_controls = ttk.Frame(self.logs)
        log_controls.pack(fill="x")
        ttk.Label(log_controls, text="任务日志", style="Step.TLabel").pack(side="left")
        action(log_controls, "清空", app._clear_log).pack(side="right")
        app._mk_log_text(self.logs, height=9, wrap_frame=False)
        self.scroll.bind_wheel()

    def build_controls(self):
        app = self.app
        card = ttk.Frame(self.footer, style="WorkspaceCard.TFrame", padding=(10, 7))
        card.pack(fill="x")
        source = ttk.Frame(card, style="WorkspaceRail.TFrame")
        source.pack(fill="x", pady=(0, 6))
        self.source_picker = action(source, "＋  选择压缩包", app._browse_file)
        self.source_picker.pack(side="left", padx=(0, 7))
        self.fit_label(source, var=app.file_var, text="或拖入文件", chars=24,
                       style="WorkspaceCard.TLabel").pack(side="left", expand=True, fill="x")

        commands = ttk.Frame(card, style="WorkspaceRail.TFrame")
        commands.pack(fill="x")
        ttk.Label(commands, text="层数", style="WorkspaceCard.TLabel").pack(side="left")
        app.cnt_cb = ttk.Combobox(commands, textvariable=app.cnt, values=self.layer_choices,
                                  state="readonly", width=3)
        app.cnt_cb.pack(side="left", padx=(5, 8))
        app.cnt_cb.bind("<<ComboboxSelected>>", app._on_layers_change)
        action(commands, "解压选项", self.toggle_options).pack(side="left")
        app.go_btn = action(commands, "↑  开始解压", app._start, "WorkspacePrimary.TButton")
        app.cancel_btn = action(commands, "■  取消解压", app._cancel, "WorkspacePrimary.TButton")
        app.cancel_btn.configure(state="disabled")
        app.go_btn.pack(side="right")

        self.options = ttk.Frame(card, style="WorkspaceRail.TFrame", padding=(0, 7, 0, 0))
        self.path_option("解压目录", app.outdir_var, app._browse_dir)
        self.path_option("最终输出", app.final_out_var, app._browse_final_out,
                         app._on_final_out_change, app._clear_final_out)
        app._mk_engine_line(self.options)
        ttk.Checkbutton(self.options, text="只保留最终解压文件夹", variable=app.keep_final_var,
                        command=app._on_keep_final_change).pack(anchor="w")
        ttk.Checkbutton(self.options, text="整理最终输出", variable=app.organize_var,
                        command=app._on_organize_change).pack(anchor="w")

    def path_option(self, caption, variable, browse, change=None, clear=None):
        row = ttk.Frame(self.options, style="WorkspaceRail.TFrame")
        row.pack(fill="x", pady=(0, 4))
        ttk.Label(row, text=caption, style="WorkspaceCard.TLabel").pack(side="left", padx=(0, 8))
        entry = ttk.Entry(row, textvariable=variable, width=16)
        entry.pack(side="left", fill="x", expand=True)
        if change:
            entry.bind("<FocusOut>", change)
            entry.bind("<Return>", change)
        action(row, "浏览", browse).pack(side="left", padx=(4, 0))
        if clear:
            action(row, "清空", clear).pack(side="left")

    def build_layers(self):
        app = self.app
        for widget in app.steps_frame.winfo_children():
            widget.destroy()
        app.rows = []
        self.layer_controls.clear()
        for index in range(1, app.cnt.get() + 1):
            slot = app._row_vars.get(index)
            if slot is None:
                slot = app._new_layer_vars(index)
                app._row_vars[index] = slot
            row = ttk.Frame(app.steps_frame)
            row.pack(fill="x", pady=2)
            details = ttk.Frame(row, padding=(10, 4))
            header = action(row, "", lambda i=index, d=details: self.toggle_layer(i, d))
            header.pack(fill="x")
            self.layer_controls.append(header)
            for label, mode in (("自动识别", "auto"), ("强制格式", "force")):
                ttk.Radiobutton(details, text=label, value=mode, variable=slot["mode"]).pack(
                    side="left", padx=(0, 4))
            ttk.Combobox(details, textvariable=slot["ext"], values=("zip", "rar", "7z"),
                         state="readonly", width=4).pack(side="left")
            ttk.Label(details, text="密码（选填）").pack(side="left", padx=(8, 3))
            ttk.Combobox(details, textvariable=slot["pw"], values=app.passwords.bucket(index),
                         width=10).pack(side="left", fill="x", expand=True)
            if index in self.open_layers:
                details.pack(fill="x")
            app.rows.append({"idx": index, **slot})
        self.update_layer_states()
        self.scroll.refresh()
        self.scroll.bind_wheel(app.steps_frame)

    def toggle_layer(self, index, details):
        if index in self.open_layers:
            self.open_layers.remove(index)
            details.pack_forget()
        else:
            self.open_layers.add(index)
            details.pack(fill="x")
        self.update_layer_states()
        self.scroll.refresh()

    def layer_label(self, header, index):
        app = self.app
        current = getattr(app, '_cur_step', 0)
        result = app._workspace_results.get(app.file_var.get())
        if app.busy:
            state = "已完成" if index < current else "解压中" if index == current else "等待"
        elif result and index <= result["ok"]:
            state = "已完成"
        else:
            state = "自动识别" if app._row_vars[index]["mode"].get() == "auto" else "强制格式"
        arrow = "▾" if index in self.open_layers else "▸"
        header.configure(text=f"{arrow}  第 {index} 层  ·  {state}")

    def update_layer_states(self):
        for index, row in enumerate(self.app.steps_frame.winfo_children(), 1):
            header = next(widget for widget in row.winfo_children() if isinstance(widget, ttk.Button))
            self.layer_controls.append(header)

    def toggle_logs(self):
        if self.logs.winfo_manager():
            self.logs.pack_forget()
        else:
            self.logs.pack(fill="both", expand=True, pady=(10, 0))
            self.app.root.after_idle(lambda: self.scroll.canvas.yview_moveto(1))
        self.scroll.refresh()

    def toggle_options(self):
        if self.options.winfo_manager():
            self.options.pack_forget()
        else:
            self.options.pack(fill="x")

    def show_source(self, *_):
        app = self.app
        source = app.file_var.get()
        self.source_title.set(Path(source).name if source else "选择或拖入压缩包")
        if source:
            app._workspace_history.pop(source, None)
            app._workspace_history[source] = None
        for widget in self.history_controls:
            widget.destroy()
        self.history_controls.clear()
        for path in list(app._workspace_history)[-5:][::-1]:
            title = Path(path).name
            if len(title) > 20:
                title = title[:17] + "…"
            style = "WorkspaceSelected.TButton" if path == source else "WorkspaceHistory.TButton"
            button = action(self.history, title, lambda item=path: app._load_file(item), style)
            button.configure(width=18)
            button.pack(fill="x", pady=1)
            self.history_controls.append(button)
        self.update_layer_states()
        self.update_result()
        self.update_actions()

    def update_result(self):
        result = self.app._workspace_results.get(self.app.file_var.get())
        path = result.get("open_dir") if result else None
        if path and os.path.isdir(path):
            if self.result_path.get() != path:
                self.result_path.set(path)
            if not self.result_frame.winfo_manager():
                self.result_frame.pack(fill="x", pady=(9, 0), before=self.logs
                                       if self.logs.winfo_manager() else None)
        else:
            self.result_frame.pack_forget()

    def open_result(self):
        result = self.app._workspace_results.get(self.app.file_var.get())
        if result and result.get("open_dir") and os.path.isdir(result["open_dir"]):
            self.open_folder(result["open_dir"])

    def update_actions(self):
        app = self.app
        if app.busy:
            app.go_btn.pack_forget()
            app.cancel_btn.pack(side="right")
        else:
            app.cancel_btn.pack_forget()
            app.go_btn.pack(side="right")
            app.go_btn.configure(state="normal" if app.file_var.get() else "disabled")
        app.cnt_cb.configure(state="disabled" if app.busy else "readonly")
        for control in (self.choose, self.source_picker, *self.history_controls):
            control.configure(state="disabled" if app.busy else "normal")

    def progress_changed(self, *_):
        self.update_actions()
        self.update_layer_states()
        self.update_result()

    def remove_traces(self, event):
        if event.widget is self.top:
            for variable, handle in self.traces:
                variable.trace_remove("write", handle)
            self.traces.clear()
