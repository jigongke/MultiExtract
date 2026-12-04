"""Main workspace widgets for MultiExtract."""
import os
from collections import OrderedDict
from datetime import datetime
from hashlib import sha1
from pathlib import Path
import tkinter as tk
from tkinter import ttk

from window_chrome import install_window_chrome

try:
    from PIL import Image, ImageDraw, ImageTk
except ImportError:
    Image = ImageDraw = ImageTk = None


_BUTTONS = (
    "WorkspacePrimary", "WorkspaceAction", "WorkspaceCardAction",
    "WorkspaceCardPrimary", "WorkspaceCaption", "WorkspaceSelected",
    "WorkspaceHistory", "WorkspaceLayer", "WorkspaceLayerOpen",
)
_PALETTE_KEYS = (
    "base", "panel", "entry_bg", "entry_fg", "fg", "muted", "accent",
    "accent_fg", "border", "select_bg", "select_fg",
)


def apply_style(app, palette=None):
    appearance = app.appearance
    if palette is None:
        palette = appearance.palette()
    style = ttk.Style(app.root)
    background = palette["base"]
    panel = palette["panel"]
    accent = palette["accent"]
    ink = palette["fg"]
    muted = palette["muted"]
    style.configure("WorkspaceRail.TFrame", background=panel)
    style.configure("WorkspaceHistory.Treeview", background=panel, fieldbackground=panel,
                    foreground=ink, borderwidth=0, rowheight=round(24 * app._dpi_factor()))
    style.map("WorkspaceHistory.Treeview",
              background=[("selected", palette["select_bg"])],
              foreground=[("selected", palette["select_fg"])])
    style.configure("WorkspaceSource.TLabel", background=panel, foreground=ink,
                    font=appearance.ui_font(1, True))
    style.configure("WorkspaceRail.TLabel", background=panel, foreground=muted)
    style.configure("WorkspaceTitle.TLabel", background=background, foreground=ink,
                    font=appearance.ui_font(9, True))
    style.configure("WorkspaceBrand.TLabel", background=panel, foreground=accent,
                    font=appearance.ui_font(3, True))
    style.configure("WorkspaceCard.TFrame", background=panel, borderwidth=1,
                    bordercolor=palette["border"], relief="solid")
    style.configure("WorkspaceCard.TLabel", background=panel, foreground=muted)

    image_element = None
    if Image is not None:
        if not hasattr(app, "_workspace_images"):
            app._workspace_images = OrderedDict()
        colors = "|".join(palette[key] for key in _PALETTE_KEYS)
        pal_key = sha1(colors.encode("ascii"), usedforsecurity=False).hexdigest()[:8]
        theme = style.theme_use()
        cache_key = (theme, pal_key)
        images = app._workspace_images.setdefault(cache_key, {})
        app._workspace_images.move_to_end(cache_key)
        existing_elements = set(style.element_names())

        def image_element(name, kind, size, matte, paint, states=(), **options):
            element = f"{name}.{pal_key}.{kind}"
            graphics = []
            for index, painter in enumerate((paint, *(painter for _, painter in states))):
                # Tcl elements survive cache eviction. Restore their original image names
                # when a palette returns, then reattach the controls to those elements.
                image_name = f"mx_{theme}_{element}_{index}"
                if image_name not in images:
                    canvas = Image.new("RGB", (size * 4, size * 4), matte)
                    painter(ImageDraw.Draw(canvas))
                    box = getattr(Image, "Resampling", Image).BOX
                    images[image_name] = ImageTk.PhotoImage(
                        canvas.resize((size, size), box), master=app.root, name=image_name)
                graphics.append(images[image_name])
            if element not in existing_elements:
                style.element_create(element, "image", graphics[0], *(
                    (state, graphic) for (state, _), graphic in zip(states, graphics[1:])
                ), **options)
                existing_elements.add(element)
            return element

    install_button_background(app, style, palette, image_element)
    install_field_styles(app, style, palette, image_element)
    if image_element is not None and len(app._workspace_images) > 8:
        app._workspace_images.popitem(last=False)
    _apply_combobox_popup(app.root, palette, appearance.ui_font())


def _rounded_rectangle(fill, border, radius=40):
    return lambda draw: draw.rounded_rectangle(
        (0, 0, 119, 119), radius=radius, fill=fill, outline=border, width=4)


def install_button_background(app, style, palette, image_element):
    accent, accent_ink = palette["accent"], palette["accent_fg"]
    select, select_ink = palette["select_bg"], palette["select_fg"]
    for name in _BUTTONS:
        button = name + ".TButton"
        caption = name == "WorkspaceCaption"
        primary = name in ("WorkspacePrimary", "WorkspaceCardPrimary")
        selected = name in ("WorkspaceSelected", "WorkspaceLayerOpen")
        on_panel = name.startswith("WorkspaceCard") or name == "WorkspaceHistory"
        matte = palette["panel" if on_panel else "base"]
        normal = accent if primary else select if selected else matte
        ink = accent_ink if primary else select_ink if selected else palette["fg"]
        hover, hover_ink = (accent, accent_ink) if selected else (select, select_ink)
        border = normal if primary or selected or name == "WorkspaceHistory" else palette["border"]
        disabled = palette["panel"]
        muted = palette["muted"]
        aligned_left = name in ("WorkspaceHistory", "WorkspaceLayer", "WorkspaceLayerOpen", "WorkspaceSelected")
        style.configure(button, background=normal, foreground=ink, bordercolor=border,
                        lightcolor=normal, darkcolor=normal, focuscolor=accent,
                        font=app.appearance.ui_font(bold=True if primary else None),
                        padding=(5, 3) if caption else (10, 5), width=2 if caption else 0,
                        anchor="w" if aligned_left else "center")
        style.map(button,
                  background=[("disabled", disabled), ("pressed", hover), ("active", hover)],
                  foreground=[("disabled", muted), ("pressed", hover_ink), ("active", hover_ink)])
        if image_element is None:
            continue
        element = image_element(
            name, "rounded", 30, matte, _rounded_rectangle(normal, border),
            states=(
                ("disabled", _rounded_rectangle(disabled, border)),
                ("active", _rounded_rectangle(hover, accent)),
                ("focus", _rounded_rectangle(normal, accent)),
            ),
            border=10, sticky="nsew",
        )
        style.layout(button, [(element, {"sticky": "nsew", "children": [
            ("Button.padding", {"sticky": "nsew", "children": [
                ("Button.label", {"sticky": "nsew"})]})]})])


def install_field_styles(app, style, palette, image_element):
    fill, ink = palette["entry_bg"], palette["entry_fg"]
    border, accent = palette["border"], palette["accent"]
    font = app.appearance.ui_font()
    for prefix, matte in (("Workspace", palette["base"]), ("WorkspaceCard", palette["panel"])):
        for control in ("TEntry", "TCombobox"):
            field = prefix + "." + control
            style.configure(field, font=font, padding=(9, 5), foreground=ink,
                            background=fill, fieldbackground=fill, insertcolor=ink, arrowcolor=ink,
                            bordercolor=border, selectbackground=palette["select_bg"],
                            selectforeground=palette["select_fg"])
            style.map(field, fieldbackground=[("disabled", matte), ("readonly", fill)],
                      foreground=[("disabled", palette["muted"]), ("readonly", ink)],
                      bordercolor=[("focus", accent)])
        if image_element is None:
            continue
        border_name = image_element(
            prefix + "Field", "border", 30, matte, _rounded_rectangle(fill, border),
            states=(("disabled", _rounded_rectangle(matte, border)), ("focus", _rounded_rectangle(fill, accent))),
            border=10, sticky="nsew",
        )

        def arrow(draw, disabled=False):
            if disabled:
                draw.rectangle((0, 0, 55, 55), fill=matte)
            draw.line(((13, 22), (27, 36), (42, 22)),
                      fill=palette["muted"] if disabled else ink, width=6, joint="curve")

        arrow_name = image_element(
            prefix + "Field", "downarrow", 14, fill, arrow,
            states=(("disabled", lambda draw: arrow(draw, disabled=True)),),
            sticky="",
        )
        for control in ("Entry", "Combobox"):
            children = [(control + ".textarea", {"sticky": "nsew"})]
            if control == "Combobox":
                children.insert(0, (arrow_name, {"side": "right", "sticky": ""}))
            style.layout(prefix + ".T" + control, [
                (border_name, {"sticky": "nsew", "children": [
                    (control + ".padding", {"sticky": "nsew", "children": children})
                ]})
            ])

    for canonical, matte in (("Radiobutton", palette["base"]), ("Checkbutton", palette["panel"])):
        control = "Workspace.T" + canonical
        style.configure(control, font=font, background=matte, foreground=palette["fg"],
                        padding=(0, 3), indicatorbackground=fill, indicatorforeground=accent,
                        bordercolor=border, focuscolor=accent)
        style.map(control, background=[("active", matte)],
                  foreground=[("disabled", palette["muted"])],
                  indicatorbackground=[("selected", accent)],
                  indicatorforeground=[("selected", palette["accent_fg"])])
        if image_element is None:
            continue

        def indicator(draw, selected=False, focused=False):
            outline = accent if selected or focused else border
            if canonical == "Radiobutton":
                draw.ellipse((5, 5, 58, 58), fill=fill, outline=outline, width=5)
                if selected:
                    draw.ellipse((17, 17, 46, 46), fill=accent)
            else:
                draw.rounded_rectangle((5, 5, 58, 58), radius=12, fill=accent if selected else fill,
                                       outline=outline, width=5)
                if selected:
                    draw.line(((16, 31), (27, 42), (48, 20)),
                              fill=palette["accent_fg"], width=6, joint="curve")

        element = image_element(
            "Workspace" + canonical, "indicator", 16, matte, indicator,
            states=(("selected", lambda draw: indicator(draw, selected=True)),
                    ("focus", lambda draw: indicator(draw, focused=True))),
        )
        style.layout(control, [(canonical + ".padding", {
            "sticky": "nsew", "children": [
                (element, {"side": "left", "sticky": ""}),
                (canonical + ".label", {"side": "left", "sticky": ""})
            ]})])


def _apply_combobox_popup(root, palette, font):
    options = {
        "background": palette["entry_bg"], "foreground": palette["entry_fg"],
        "selectBackground": palette["select_bg"], "selectForeground": palette["select_fg"],
        "highlightThickness": 0, "font": font,
    }
    for option, value in options.items():
        root.option_add("*TCombobox*Listbox." + option, value)

    # The option database only applies when the listbox is created.
    pending = root.winfo_children()
    while pending:
        widget = pending.pop()
        pending.extend(widget.winfo_children())
        if isinstance(widget, ttk.Combobox):
            listbox = f"{widget}.popdown.f.l"
            if root.tk.getboolean(root.tk.call("winfo", "exists", listbox)):
                config = [item for option, value in options.items() for item in ("-" + option.lower(), value)]
                root.tk.call(listbox, "configure", *config)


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
        self._history_paths = []
        self.layer_controls = []
        self.layer_details = []
        self.layer_passwords = []
        self._last_progress_step = None
        self.source_title = tk.StringVar(master=app.root)
        if os.name == "nt":
            header = ttk.Frame(self.top, padding=(14, 3))
            header.pack(fill="x")
            title = ttk.Label(header, text="破壳解压", style="Step.TLabel")
            title.pack(side="left")
            install_window_chrome(app, self.top, header, title, action)
            ttk.Separator(self.top).pack(fill="x")
        self.shell = ttk.Frame(self.top)
        self.shell.pack(fill="both", expand=True)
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
        rail = ttk.Frame(self.shell, style="WorkspaceRail.TFrame", padding=(12, 15), width=178)
        rail.pack_propagate(False)
        rail.pack(side="left", fill="y")
        ttk.Label(rail, text="MultiExtract", style="WorkspaceBrand.TLabel").pack(anchor="w")
        ttk.Label(rail, text="破壳解压", style="WorkspaceRail.TLabel").pack(
            anchor="w", pady=(1, 20))
        self.choose = action(rail, "＋  新建任务", app._browse_file, "WorkspaceHistory.TButton")
        self.choose.pack(fill="x")
        ttk.Label(rail, text="历史任务", style="WorkspaceRail.TLabel").pack(
            anchor="w", pady=(20, 6))
        footer = ttk.Frame(rail, style="WorkspaceRail.TFrame")
        footer.pack(side="bottom", fill="x")
        action(footer, "设置", app.open_settings, "WorkspaceHistory.TButton").pack(fill="x", pady=(0, 3))
        action(footer, "迷你模式", app.toggle_layout_mode, "WorkspaceHistory.TButton").pack(fill="x")
        history_panel = ttk.Frame(rail, style="WorkspaceRail.TFrame")
        history_panel.pack(fill="both", expand=True, pady=(0, 8))
        self.history = ttk.Treeview(history_panel, show="tree", columns=("time",), selectmode="browse",
                                    style="WorkspaceHistory.Treeview", takefocus=True)
        self.history.column("#0", width=86, minwidth=52)
        self.history.column("time", width=48, minwidth=42, stretch=False, anchor="e")
        scrollbar = ttk.Scrollbar(history_panel, orient="vertical", command=self.history.yview)
        self.history.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.history.pack(side="left", fill="both", expand=True)
        self.history.bind("<<TreeviewSelect>>", self.select_history)

    def build_content(self, scroll_type):
        app = self.app
        main = ttk.Frame(self.shell, padding=(13, 0, 0, 0))
        main.pack(side="left", fill="both", expand=True)
        self.main = main
        header = ttk.Frame(main, padding=(9, 10))
        header.pack(fill="x")
        ttk.Label(header, text="解压工作区", style="Step.TLabel").pack(side="left")
        self.log_button = action(header, "运行日志", self.toggle_logs)
        self.log_button.pack(side="right")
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
        self.title.pack(fill="x", pady=(2, 3))
        label = self.fit_label(body, var=app.engine_state, chars=42, style="Hint.TLabel")
        label.pack(fill="x", pady=(2, 9))
        app.engine_state_label = label

        app._mk_progress_bars(body)
        layers_header = ttk.Frame(body)
        layers_header.pack(fill="x", pady=(15, 3))
        ttk.Label(layers_header, text="解压过程", style="Step.TLabel").pack(side="left")
        self.layers_toggle = action(layers_header, "展开全部", self.toggle_all_layers)
        self.layers_toggle.pack(side="right")
        app.steps_frame = ttk.Frame(body)
        app.steps_frame.pack(fill="x")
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
        self.source_picker = action(source, "选择压缩包", app._browse_file, "WorkspaceCardAction.TButton")
        self.source_picker.pack(side="right", padx=(8, 0))
        self.result_button = action(source, "打开结果", self.open_result, "WorkspaceCardAction.TButton")
        self.fit_label(source, var=app.file_var, text="或拖入文件", chars=24,
                       style="WorkspaceCard.TLabel").pack(side="left", expand=True, fill="x")

        presets = ttk.Frame(card, style="WorkspaceRail.TFrame")
        presets.pack(fill="x", pady=(0, 6))
        ttk.Label(presets, text="层数存档", style="WorkspaceCard.TLabel").pack(side="left")
        self.layer_buttons = {}
        for choice in self.layer_choices:
            count = int(choice)
            button = action(presets, "", lambda n=count: self.select_layer_count(n),
                            "WorkspaceCardAction.TButton")
            button.configure(width=6)
            button.pack(side="left", padx=(4, 0))
            self.layer_buttons[count] = button
        self.save_preset = action(presets, "保存当前档", self.save_layer_preset, "WorkspaceCardAction.TButton")
        self.save_preset.pack(side="left", padx=(8, 0))

        commands = ttk.Frame(card, style="WorkspaceRail.TFrame")
        commands.pack(fill="x")
        action(commands, "解压选项", self.toggle_options, "WorkspaceCardAction.TButton").pack(side="left")
        preference = ttk.Combobox(commands, textvariable=app.pref_var, state="readonly",
                                  width=9, style="WorkspaceCard.TCombobox",
                                  values=("自动检测", "WinRAR", "7-Zip", "Bandizip"))
        preference.pack(side="left", padx=(8, 0))
        preference.bind("<<ComboboxSelected>>", app._on_engine_pref_change)
        app.go_btn = action(commands, "↑  开始解压", app._start, "WorkspaceCardPrimary.TButton")
        app.cancel_btn = action(commands, "■  取消解压", app._cancel, "WorkspaceCardPrimary.TButton")
        app.cancel_btn.configure(state="disabled")
        app.go_btn.pack(side="right")

        self.options = ttk.Frame(card, style="WorkspaceRail.TFrame", padding=(0, 7, 0, 0))
        self.path_option("解压目录", app.outdir_var, app._browse_dir)
        self.path_option("最终输出", app.final_out_var, app._browse_final_out,
                         app._on_final_out_change, app._clear_final_out)
        action(self.options, "恢复自动检测", app._auto_engine, "WorkspaceCardAction.TButton").pack(anchor="w", pady=(2, 3))
        ttk.Checkbutton(self.options, style="Workspace.TCheckbutton", text="只保留最终解压文件夹", variable=app.keep_final_var,
                        command=app._on_keep_final_change).pack(anchor="w")
        ttk.Checkbutton(self.options, style="Workspace.TCheckbutton", text="整理最终输出", variable=app.organize_var,
                        command=app._on_organize_change).pack(anchor="w")
        ttk.Checkbutton(self.options, style="Workspace.TCheckbutton", text="整理时删除顶层 JPG/JPEG",
                        variable=app.delete_final_jpg_var,
                        command=app._on_delete_final_jpg_change).pack(anchor="w")

    def select_layer_count(self, count):
        if not self.app.busy:
            self.app.cnt.set(count)
            self.app._on_layers_change()
            self.update_actions()

    def save_layer_preset(self):
        if self.app._save_active_layer_profile(force=True):
            self.update_actions()
        else:
            self.toggle_logs(show=True)

    def path_option(self, caption, variable, browse, change=None, clear=None):
        row = ttk.Frame(self.options, style="WorkspaceRail.TFrame")
        row.pack(fill="x", pady=(0, 4))
        ttk.Label(row, text=caption, style="WorkspaceCard.TLabel").pack(side="left", padx=(0, 8))
        entry = ttk.Entry(row, textvariable=variable, width=16, style="WorkspaceCard.TEntry")
        entry.pack(side="left", fill="x", expand=True)
        if change:
            entry.bind("<FocusOut>", change)
            entry.bind("<Return>", change)
        action(row, "浏览", browse, "WorkspaceCardAction.TButton").pack(side="left", padx=(4, 0))
        if clear:
            action(row, "清空", clear, "WorkspaceCardAction.TButton").pack(side="left")

    def build_layers(self):
        app = self.app
        for widget in app.steps_frame.winfo_children():
            widget.destroy()
        app.rows = []
        self.layer_controls.clear()
        self.layer_details.clear()
        self.layer_passwords.clear()
        self.open_layers.intersection_update(range(1, app.cnt.get() + 1))
        for index in range(1, app.cnt.get() + 1):
            slot = app._row_vars[index]
            row = ttk.Frame(app.steps_frame)
            row.pack(fill="x", pady=2)
            details = ttk.Frame(row, padding=(10, 4))
            header = action(row, "", lambda i=index: self.set_layer_open(i, i not in self.open_layers),
                            "WorkspaceLayer.TButton")
            self.layer_label(header, index)
            header.pack(fill="x")
            self.layer_controls.append(header)
            for label, mode in (("自动识别", "auto"), ("强制格式", "force")):
                ttk.Radiobutton(details, text=label, value=mode, variable=slot["mode"],
                                style="Workspace.TRadiobutton", command=self.update_layer_states).pack(
                    side="left", padx=(0, 4))
            ttk.Combobox(details, textvariable=slot["ext"], values=("zip", "rar", "7z"),
                         state="readonly", width=4, style="Workspace.TCombobox").pack(side="left")
            ttk.Label(details, text="密码（选填）").pack(side="left", padx=(8, 3))
            field = app._password_combobox(details, slot["pw"], width=10, style="Workspace.TCombobox")
            field.pack(side="left", fill="x", expand=True)
            self.layer_details.append(details)
            self.layer_passwords.append(field)
            if index in self.open_layers:
                details.pack(fill="x")
            app.rows.append({"idx": index, **slot})
        self.update_layer_states()
        self.update_layers_toggle()
        self.scroll.bind_wheel(app.steps_frame)

    def update_layers_toggle(self):
        self.layers_toggle.configure(text="收起全部" if len(self.open_layers) == len(self.layer_details) else "展开全部")

    def set_layer_open(self, index, opened):
        details = self.layer_details[index - 1]
        if opened:
            self.open_layers.add(index)
            details.pack(fill="x")
        else:
            self.open_layers.discard(index)
            details.pack_forget()
        self.layer_label(self.layer_controls[index - 1], index)
        self.update_layers_toggle()

    def toggle_all_layers(self):
        opened = len(self.open_layers) < len(self.layer_details)
        for index in range(1, len(self.layer_details) + 1):
            self.set_layer_open(index, opened)

    def focus_layer_password(self, index):
        if not 1 <= index <= len(self.layer_passwords):
            return
        self.set_layer_open(index, True)
        field = self.layer_passwords[index - 1]
        field.update_idletasks()
        canvas = self.scroll.canvas
        bounds = canvas.bbox(self.scroll._win)
        if bounds and bounds[3] > canvas.winfo_height():
            top = field.winfo_rooty() - self.scroll.inner.winfo_rooty()
            canvas.yview_moveto(max(0, top - 40) / bounds[3])
        field.focus_set()
        field.selection_range(0, "end")

    def layer_label(self, header, index):
        app = self.app
        current = getattr(app, '_cur_step', 0)
        result = app.task_history.result(app.file_var.get())
        if app.busy:
            state = "已完成" if index < current else "解压中" if index == current else "等待"
        elif result and index <= result["ok"]:
            state = "已完成"
        else:
            state = "自动识别" if app._row_vars[index]["mode"].get() == "auto" else "强制格式"
        expanded = index in self.open_layers
        text = f"{'▾' if expanded else '▸'}  第 {index} 层  ·  {state}"
        style = "WorkspaceLayerOpen.TButton" if expanded else "WorkspaceLayer.TButton"
        if header.cget("text") != text or header.cget("style") != style:
            header.configure(text=text, style=style)

    def update_layer_states(self):
        for index, header in enumerate(self.layer_controls, 1):
            self.layer_label(header, index)

    def toggle_logs(self, *, show=False):
        if self.logs.winfo_manager():
            if not show:
                self.logs.pack_forget()
                self.log_button.configure(text="运行日志", style="WorkspaceAction.TButton")
            return
        self.logs.pack(fill="both", expand=True, pady=(10, 0))
        self.log_button.configure(text="收起日志", style="WorkspaceSelected.TButton")

        def reveal():
            if self.logs.winfo_manager():
                self.logs.update_idletasks()
                self.scroll.canvas.yview_moveto(1)

        self.logs.after_idle(reveal)

    def toggle_options(self):
        if self.options.winfo_manager():
            self.options.pack_forget()
        else:
            self.options.pack(fill="x")

    def show_source(self, *_):
        app = self.app
        source = app.file_var.get()
        self.source_title.set(Path(source).name if source else "选择或拖入压缩包")
        self.update_history()
        self.update_layer_states()
        self.update_result()
        self.update_actions()

    def update_history(self):
        records = self.app.task_history.ordered()
        if records != self._history_paths:
            old_position = self.history.yview()[0]
            self.history.delete(*self.history.get_children())
            today = datetime.now().date()
            for index, (path, timestamp) in enumerate(records):
                stamp = datetime.fromtimestamp(timestamp / 1_000_000_000)
                time_text = stamp.strftime("%H:%M" if stamp.date() == today else "%m-%d")
                self.history.insert("", "end", iid=str(index), text=Path(path).name, values=(time_text,))
            self._history_paths = records
            self.history.yview_moveto(old_position)
        source = self.app.file_var.get()
        row = next((str(i) for i, (path, _) in enumerate(records) if path == source), None)
        if row is not None and self.history.selection() != (row,):
            self.history.selection_set(row)
        elif row is None and self.history.selection():
            self.history.selection_remove(*self.history.selection())

    def select_history(self, _event):
        selected = self.history.selection()
        if not selected:
            return
        path, _ = self._history_paths[int(selected[0])]
        if self.app.busy:
            self.update_history()
        elif path != self.app.file_var.get():
            self.app._load_file(path, from_history=True)

    def update_result(self):
        result = self.app.task_history.result(self.app.file_var.get())
        path = result.get("open_dir") if result else None
        if path and os.path.isdir(path):
            if not self.result_button.winfo_manager():
                self.result_button.pack(side="right", padx=(8, 0), after=self.source_picker)
        else:
            self.result_button.pack_forget()

    def open_result(self):
        result = self.app.task_history.result(self.app.file_var.get())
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
            app.go_btn.configure(state="normal" if os.path.isfile(app.file_var.get()) else "disabled")
        for count, button in self.layer_buttons.items():
            style = "WorkspaceSelected.TButton" if count == app.cnt.get() else "WorkspaceCardAction.TButton"
            saved = " ✓" if app.passwords.has_saved_preset(count) else ""
            button.configure(text=f"{count} 层{saved}", state="disabled" if app.busy else "normal",
                             style=style)
        for control in (self.choose, self.source_picker, self.save_preset):
            control.configure(state="disabled" if app.busy else "normal")

    def progress_changed(self, *_):
        step = (self.app.busy, getattr(self.app, "_cur_step", 0))
        if step != self._last_progress_step:
            self._last_progress_step = step
            self.update_layer_states()

    def remove_traces(self, event):
        if event.widget is self.top:
            for variable, handle in self.traces:
                variable.trace_remove("write", handle)
            self.traces.clear()
