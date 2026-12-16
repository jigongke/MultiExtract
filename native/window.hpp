#pragma once
#include "pipeline.hpp"
#include "store.hpp"
#include "canvas.hpp"
inline QLabel *label(S text, S style = {}) {
    auto l = new QLabel(text);
    l->setObjectName(style);
    l->setTextFormat(Qt::PlainText);
    return l;
}
inline QHBoxLayout *row(QBoxLayout *parent, int space = 9) {
    auto r = new QHBoxLayout;
    r->setSpacing(space);
    parent->addLayout(r);
    return r;
}
inline QVBoxLayout *panel(QWidget *w, int pad = 16, int gap = 10) {
    auto l = new QVBoxLayout(w);
    l->setContentsMargins(pad, pad, pad, pad);
    l->setSpacing(gap);
    return l;
}
inline QVBoxLayout *card(QBoxLayout *l) {
    auto box = new QFrame;
    box->setObjectName("card");
    l->addWidget(box);
    return panel(box);
}
inline void reveal(S path) {
    if (QFileInfo(path).isDir())
        QDesktopServices::openUrl(QUrl::fromLocalFile(path));
}
struct Layer {
    QWidget *box;
    QComboBox *format, *password;
    QPushButton *show;
};
class Window : public QMainWindow {
  public:
    Store store;
    J &cfg = store.cfg;
    Vault &vault = store.vault;
    Canvas *base;
    DropIcon *icon;
    QWidget *metrics;
    QWidget *side, *work, *head, *options, *layersBox;
    QLabel *selection, *hint, *counter, *status, *speed, *progressText, *tip, *summary, *num, *notice;
    QProgressBar *total, *part;
    QListWidget *list;
    QPushButton *start, *cancel, *clear, *open, *compact, *switchTheme, *optButton;
    QCheckBox *menuBox;
    QLineEdit *scratch, *target;
    QComboBox *ramMode;
    QDoubleSpinBox *ramLimit;
    QComboBox *engine;
    QMap<S, QCheckBox *> flags;
    QPlainTextEdit *viewer = nullptr;
    int viewed = -1;
    S viewedTask;
    qsizetype displayedLength = 0;
    int displayedGeneration = -1;
    QList<Layer> layers;
    QList<QPushButton *> tabs;
    Paths pending, waiting, completed;
    QMap<S, Job> jobs;
    QSet<S> runningFiles;
    QMap<S, J> results;
    QMap<S, QListWidgetItem *> items;
    QMap<S, S> tools;
    QThreadPool pool;
    QNetworkAccessManager web;
    QTimer pulse;
    int count = 1, scans = 0;
    bool mini = false, closing = false;
    S active, link, notes, accent;
    QSize normalSize;
    QStringList keys{"auto", "7zip", "bandizip", "winrar", "unrar"};
    bool testing = false;
    QPushButton *button(QBoxLayout *l, S text, std::function<void()> fn, S name = {}) {
        auto b = new QPushButton(text);
        b->setObjectName(name);
        l->addWidget(b);
        connect(b, &QPushButton::clicked, this, [fn] { fn(); });
        return b;
    }
    void shortcut(QKeySequence s, std::function<void()> fn) {
        connect(new QShortcut(s, this), &QShortcut::activated, this, fn);
    }
    void theme() {
        static const QMap<S, S> colors{
            {"eye", "#137960"}, {"warm", "#b45619"}, {"ocean", "#007597"}, {"violet", "#7154cc"}};
        S name = cfg["theme"].toString();
        bool dark = name == "dark" || name == "violet" ||
                    (name == "system" && qApp->styleHints()->colorScheme() == Qt::ColorScheme::Dark);
        accent = colors.value(name, dark ? "#547cf1" : "#275ce4");
        auto font = QFont(cfg["font_ui"].toString("Microsoft YaHei UI"));
        if (font.family().isEmpty())
            font.setFamily("Microsoft YaHei UI");
        font.setBold(cfg["font_ui_bold"].toBool());
        qApp->setFont(font);
        QPalette pal = qApp->style()->standardPalette();
        base->color = QColor(dark ? "#141923" : "#f3f6fb");
        icon->accent = accent;
        icon->update();
        base->mode = cfg["image_mode"].toString("cover");
        base->dim = cfg["image_dim"].toInt();
        base->blend = cfg["image_blend"].toInt();
        base->update();
        if (dark) {
            for (auto role : {QPalette::Base, QPalette::Window, QPalette::Button})
                pal.setColor(role, QColor("#202735"));
            for (auto role : {QPalette::Text, QPalette::ButtonText, QPalette::WindowText})
                pal.setColor(role, Qt::white);
        }
        pal.setColor(QPalette::Highlight, QColor(accent));
        qApp->setPalette(pal);
        S css = themeSheet(accent, dark, qBound(8, cfg["font_ui_size"].toInt(10), 16));
        css += "QComboBox::down-arrow {image: url('" + appDir() + "/arrow.png');width:12px;height:8px;}";
        if (dark)
            css += "QLabel#badge,QPushButton#link,QListWidget::item:selected{color:#a7c4ff;}";
        qApp->setStyleSheet(css);
        switchTheme->setText(dark ? "浅色" : "深色");
        base->setStyleSheet({});
        base->loadBackground(name == "image" ? cfg["custom_image"].toString() : S());
    }
    Window(bool test = false) : testing(test) {
        setWindowTitle("破壳解压   ·   MultiExtract  4.0.0");
        setWindowIcon(QIcon(appDir() + "/app.png"));
        setAcceptDrops(true);
        pool.setMaxThreadCount(2);
        auto central = new QWidget;
        setCentralWidget(central);
        auto body = new QHBoxLayout(central);
        body->setContentsMargins(0, 0, 0, 0);
        body->setSpacing(0);
        side = new QFrame;
        side->setObjectName("side");
        side->setFixedWidth(224);
        body->addWidget(side);
        auto sidebar = panel(side, 14, 8);
        auto brand = row(sidebar);
        auto logo = label("");
        logo->setPixmap(windowIcon().pixmap(36, 36));
        brand->addWidget(logo);
        auto names = new QVBoxLayout;
        names->setSpacing(0);
        names->addWidget(label("破壳解压", "brand"));
        names->addWidget(label("MultiExtract    4.0.0", "muted"));
        brand->addLayout(names, 1);
        sidebar->addSpacing(13);
        button(sidebar, "＋   选择文件", [this] { choose(); }, "action");
        button(sidebar, "选择文件夹", [this] {
            auto p = QFileDialog::getExistingDirectory(this, "选择文件夹");
            if (!p.isEmpty())
                add({p});
        });
        sidebar->addSpacing(10);
        auto history = row(sidebar);
        history->addWidget(label("任务记录", "muted"));
        history->addStretch();
        num = label("", "muted");
        history->addWidget(num);
        list = new QListWidget;
        list->setUniformItemSizes(true);
        list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        list->setTextElideMode(Qt::ElideMiddle);
        list->setContextMenuPolicy(Qt::CustomContextMenu);
        sidebar->addWidget(list, 1);
        connect(list, &QListWidget::currentItemChanged, this, [this](QListWidgetItem *it) {
            if (!it)
                return;
            active = it->data(Qt::UserRole).toString();
            refresh();
        });
        connect(list, &QListWidget::customContextMenuRequested, this, [this](QPoint pt) {
            auto it = list->itemAt(pt);
            if (!it)
                return;
            list->setCurrentItem(it);
            S file = active;
            QMenu pop;
            pop.addAction("重新选择", [this, file] { add({file}); });
            pop.addAction("打开源目录", [file] { reveal(QFileInfo(file).absolutePath()); });
            pop.addAction("打开结果", [this, file] { reveal(results.value(file)["open_dir"].toString()); });
            pop.addAction("查看运行日志", [this] { logs(); });
            pop.addAction("移除记录", [this, file] { forget(file); });
            pop.addAction("清空已结束记录", [this] {
                if (ask("清空已结束和未开始的记录？源文件和解压结果会保留。"))
                    for (auto f : items.keys())
                        forget(f);
            });
            pop.exec(list->viewport()->mapToGlobal(pt));
        });
        button(sidebar, "问题反馈与工单", [this] { feedback(); }, "nav");
        button(sidebar, "设置与密码库", [this] { settings(); }, "nav");
        button(sidebar, "帮助与更新", [this] { help(); }, "nav");
        auto right = new QWidget;
        right->setObjectName("right");
        auto column = panel(right, 0, 0);
        body->addWidget(right, 1);
        auto scroll = new QScrollArea;
        scroll->setWidgetResizable(true);
        column->addWidget(scroll, 1);
        base = new Canvas;
        base->setObjectName("base");
        scroll->setWidget(base);
        auto main = panel(base, 20, 12);
        head = new QWidget;
        auto header = new QHBoxLayout(head);
        header->setContentsMargins(0, 0, 0, 0);
        header->addWidget(label("解压工作区", "headline"));
        header->addStretch();
        switchTheme = button(header, "深色", [this] {
            cfg["theme"] = switchTheme->text() == "深色" ? "dark" : "light";
            theme();
            persist();
        });
        button(header, "运行日志", [this] { logs(); });
        compact = button(header, "迷你模式", [this] { setMini(!mini); });
        main->addWidget(head);
        notice = label("", "badge");
        notice->setWordWrap(true);
        main->addWidget(notice);
        notice->hide();
        auto input = card(main);
        auto drop = row(input, 14);
        icon = new DropIcon;
        drop->addWidget(icon);
        auto description = new QVBoxLayout;
        description->setSpacing(5);
        drop->addLayout(description, 1);
        auto top = row(description);
        selection = label("", "title");
        selection->setMinimumWidth(100);
        selection->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        top->addWidget(selection, 1);
        clear = button(
            top, "取消选择",
            [this] {
                pending.clear();
                list->setCurrentRow(-1);
                active.clear();
                refresh();
            },
            "link");
        open = button(top, "打开结果", [this] { reveal(results.value(active)["open_dir"].toString()); });
        button(top, "添加文件", [this] { choose(); });
        hint = label("", "muted");
        hint->setMinimumWidth(100);
        hint->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        description->addWidget(hint);
        metrics = new QWidget;
        auto metricsLayout = panel(metrics, 0, 7);
        input->addWidget(metrics);
        auto prog = row(metricsLayout);
        status = label("就绪", "badge");
        prog->addWidget(status);
        speed = label("", "muted");
        prog->addWidget(speed);
        prog->addStretch();
        progressText = label("0%", "badge");
        prog->addWidget(progressText);
        auto bar = [&](S name) {
            auto l = row(metricsLayout);
            l->addWidget(label(name, "muted"));
            auto p = new QProgressBar;
            p->setRange(0, 100);
            p->setValue(0);
            p->setTextVisible(false);
            l->addWidget(p, 1);
            return p;
        };
        total = bar("总进度");
        part = bar("当前层");
        tip = label("", "muted");
        tip->setWordWrap(true);
        input->addWidget(tip);
        tip->hide();
        auto config = card(main);
        layersBox = config->parentWidget();
        auto profiles = row(config, 6);
        profiles->addWidget(label("解压层数", "title"));
        profiles->addSpacing(5);
        for (int i = 1; i <= 5; i++) {
            auto b = button(profiles, S::number(i) + " 层", [this, i] { loadProfile(i); });
            b->setCheckable(true);
            tabs << b;
        }
        profiles->addStretch();
        button(profiles, "保存当前档", [this] { saveProfile(); }, "link");
        for (int i = 1; i <= 5; i++) {
            Layer l{};
            l.box = new QWidget;
            auto r = new QHBoxLayout(l.box);
            r->setContentsMargins(0, 0, 0, 0);
            r->setSpacing(10);
            r->addWidget(label(S("第 %1 层").arg(i), "muted"));
            l.format = new QComboBox;
            l.format->addItems({"自动识别", "强制 ZIP", "强制 RAR", "强制 7z"});
            l.format->setMinimumWidth(125);
            r->addWidget(l.format);
            l.password = new QComboBox;
            l.password->setEditable(true);
            l.password->setInsertPolicy(QComboBox::NoInsert);
            l.password->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
            auto edit = l.password->lineEdit();
            edit->setEchoMode(QLineEdit::Password);
            edit->setPlaceholderText("输入密码或从密码库选择");
            edit->setAcceptDrops(false);
            l.password->setAcceptDrops(false);
            edit->setClearButtonEnabled(true);
            r->addWidget(l.password, 1);
            l.show = button(r, "显示", [edit] {
                edit->setEchoMode(edit->echoMode() == QLineEdit::Normal ? QLineEdit::Password
                                                                        : QLineEdit::Normal);
            });
            connect(l.show, &QPushButton::clicked, l.show, [edit, b = l.show] {
                b->setText(edit->echoMode() == QLineEdit::Normal ? "隐藏" : "显示");
            });
            layers << l;
            config->addWidget(l.box);
        }
        auto output = card(main);
        work = output->parentWidget();
        auto routes = row(output);
        optButton = button(routes, "输出选项   ＋", [this] { expand(options->isHidden()); });
        summary = label("", "muted");
        summary->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        routes->addWidget(summary, 1);
        menuBox = new QCheckBox("右键快速解压");
        menuBox->setChecked(cfg["explorer_menu"].toBool());
        routes->addWidget(menuBox);
        connect(menuBox, &QCheckBox::clicked, this, [this](bool on) {
            if (!explorer(on)) {
                menuBox->setChecked(!on);
                message("右键菜单写入失败");
            }
            persist();
        });
        options = new QWidget;
        auto opts = panel(options, 0);
        output->addWidget(options);
        options->hide();
        auto field = [&](S title, S key, S placeholder) {
            auto l = row(opts);
            l->addWidget(label(title));
            auto edit = new QLineEdit(cfg[key].toString());
            edit->setPlaceholderText(placeholder);
            edit->setClearButtonEnabled(true);
            l->addWidget(edit, 1);
            button(l, "浏览", [this, edit, title] {
                S p = QFileDialog::getExistingDirectory(this, title);
                if (!p.isEmpty())
                    edit->setText(pathWin(p));
            });
            connect(edit, &QLineEdit::textChanged, this, [this] { updateSummary(); });
            return edit;
        };
        scratch = field("解压目录", "scratch", "默认在源文件旁创建独立任务目录");
        target = field("最终输出", "final_outdir", "留空则保存在任务目录内");
        auto memory = row(opts);
        memory->addWidget(label("ENC 暂存"));
        ramMode = new QComboBox;
        ramMode->addItems({"自动", "自定义上限", "仅磁盘"});
        ramMode->setCurrentIndex(qBound(0, cfg["ram_mode"].toInt(), 2));
        memory->addWidget(ramMode);
        ramLimit = new QDoubleSpinBox;
        MEMORYSTATUSEX memoryInfo{};
        memoryInfo.dwLength = sizeof(memoryInfo);
        const double physical = GlobalMemoryStatusEx(&memoryInfo) ? memoryInfo.ullTotalPhys / 1073741824.0 : 8.;
        ramLimit->setDecimals(2);
        ramLimit->setRange(0.25, qMax(0.25, std::ceil(physical)));
        ramLimit->setSingleStep(0.25);
        ramLimit->setSuffix(" GiB");
        ramLimit->setValue(cfg["ram_gib"].toDouble(4.0));
        ramLimit->setKeyboardTracking(false);
        memory->addWidget(ramLimit);
        auto hintRam = label("", "muted");
        memory->addWidget(hintRam, 1);
        auto applyRam = [this, hintRam, physical] {
            int mode = ramMode->currentIndex();
            ramLimit->setVisible(mode == 1);
            RamZip::limitMiB = mode == 0 ? -1 : mode == 2 ? 0 : int(ramLimit->value() * 1024);
            hintRam->setText(mode == 0 ? S("共享上限约 %1 GiB，内存不足时用磁盘").arg(physical/3, 0, 'f', 2)
                              : mode == 1 ? "全部任务共享，内存不足时用磁盘" : "内部 ZIP 写入解压目录");
            hintRam->setToolTip("仅限制 ENC 临时 ZIP，新分配时生效。已占用的内存将在该层完成时释放。");
        };
        connect(ramMode, &QComboBox::currentIndexChanged, this, applyRam);
        connect(ramLimit, &QDoubleSpinBox::valueChanged, this, applyRam);
        applyRam();
        auto flag = [&](QBoxLayout *r, S name, S text, bool def = false) {
            auto b = new QCheckBox(text);
            b->setChecked(cfg[name].toBool(def));
            flags[name] = b;
            r->addWidget(b);
            connect(b, &QCheckBox::clicked, this, [this] { updateSummary(); });
        };
        auto f = row(opts);
        flag(f, "keep_final_only", "只保留最终层", true);
        flag(f, "organize_final", "整理最终输出", true);
        flag(f, "group_final_output", "按任务建文件夹");
        f = row(opts);
        flag(f, "verify_final", "SHA-256 校验");
        flag(f, "auto_open_result", "自动打开结果");
        flag(f, "delete_final_jpg", "删除顶层 JPG/JPEG");
        connect(target, &QLineEdit::textEdited, this, [this] {
            if (!target->text().isEmpty())
                flags["organize_final"]->setChecked(true);
        });
        main->addStretch();
        auto footer = row(column);
        footer->setContentsMargins(20, 9, 20, 13);
        engine = new QComboBox;
        engine->addItems({"自动选择引擎", "7-Zip", "Bandizip", "WinRAR", "UnRAR"});
        engine->setCurrentIndex(qMax(0, keys.indexOf(cfg["engine_pref"].toString())));
        footer->addWidget(engine);
        button(footer, "引擎", [this] { engines(); });
        counter = label("", "muted");
        footer->addWidget(counter, 1);
        cancel = button(footer, "取消任务", [this] { stopOne(); });
        start = button(footer, "开始解压", [this] { submit(); }, "action");
        start->setMinimumSize(126, 44);
        shortcut(QKeySequence::Open, [this] { choose(); });
        shortcut(QKeySequence("Ctrl+Return"), [this] { submit(); });
        shortcut(QKeySequence("Ctrl+Enter"), [this] { submit(); });
        shortcut(QKeySequence("Ctrl+,"), [this] { settings(); });
        shortcut(QKeySequence("Esc"), [this] { stopOne(); });
        shortcut(QKeySequence("F1"), [this] { help(); });
        shortcut(QKeySequence("Ctrl+Q"), [this] { close(); });
        auto del = new QShortcut(QKeySequence::Delete, list);
        del->setContext(Qt::WidgetShortcut);
        connect(del, &QShortcut::activated, this, [this] { forget(active); });
        theme();
        loadProfile(qBound(1, cfg["layers"].toInt(3), 5));
        restoreHistory();
        updateSummary();
        refresh();
        resize(qBound(920, cfg["w"].toInt(1040), 1500), qBound(580, cfg["h"].toInt(650), 1100));
        if (cfg["ui_layout_mode"] == "compact")
            setMini(true);
        connect(&pulse, &QTimer::timeout, this, [this] { poll(); });
        pulse.setInterval(100);
        tools = discover(cfg["engine"].toString());
        updateEngines();
        if (!store.warning.isEmpty())
            announce(store.warning);
        if (!testing) {
            connect(qApp->styleHints(), &QStyleHints::colorSchemeChanged, this, [this] {
                if (cfg["theme"].toString() == "system")
                    theme();
            });
            QTimer::singleShot(1800, this, [this] { checkUpdate(false); });
            auto hourly = new QTimer(this);
            connect(hourly, &QTimer::timeout, this, [this] { checkUpdate(false); });
            hourly->start(3600000);
        }
    }
    void announce(S s) {
        notice->setText(s);
        notice->setVisible(!s.isEmpty());
    }
    void message(S s) { QMessageBox::information(this, "破壳解压", s); }
    bool ask(S s) { return QMessageBox::question(this, "破壳解压", s) == QMessageBox::Yes; }
    void setMini(bool on) {
        mini = on;
        side->setVisible(!on);
        layersBox->setVisible(!on);
        work->setVisible(!on);
        compact->setText(on ? "工作区" : "迷你模式");
        if (on) {
            normalSize = size();
            resize(685, 325);
        } else
            resize(normalSize);
    }
    void expand(bool on) {
        options->setVisible(on);
        optButton->setText(on ? "输出选项   −" : "输出选项   ＋");
    }
    void updateSummary() {
        S text = flags["organize_final"]->isChecked() && !target->text().isEmpty()
                     ? target->text()
                     : (scratch->text().isEmpty() ? "源文件所在目录" : scratch->text());
        if (flags["verify_final"]->isChecked())
            text += "   ·   SHA-256";
        summary->setText(text);
        summary->setToolTip(text);
    }
    void persist() {
        cfg["layers"] = count;
        cfg["ram_mode"] = ramMode->currentIndex();
        cfg["ram_gib"] = ramLimit->value();
        cfg["explorer_menu"] = menuBox->isChecked();
        cfg["scratch"] = scratch->text();
        cfg["final_outdir"] = target->text();
        cfg["engine_pref"] = keys.at(engine->currentIndex());
        cfg["ui_layout_mode"] = mini ? "compact" : "workbench";
        if (!mini) {
            cfg["w"] = width();
            cfg["h"] = height();
        }
        for (auto key : flags.keys())
            cfg[key] = flags[key]->isChecked();
        if (!store.persist())
            announce("无法保存设置");
    }
    void refreshChoices() {
        for (auto l : layers) {
            S text = l.password->currentText();
            l.password->clear();
            l.password->addItems(vault.choices());
            l.password->setEditText(text);
        }
        for (int i = 0; i < 5; i++)
            tabs[i]->setText(S::number(i + 1) + " 层" +
                             (vault.presets.contains(S::number(i + 1)) ? " ✓" : ""));
    }
    void loadProfile(int n) {
        count = n;
        refreshChoices();
        A arr = vault.presets.value(S::number(n)).toArray();
        for (int i = 0; i < 5; i++) {
            tabs[i]->setChecked(n == i + 1);
            auto l = layers[i];
            l.box->setVisible(i < n);
            A a = arr.at(i).toArray();
            S key = a.isEmpty() ? vault.defaults[S::number(i + 1)].toString() : a.at(0).toString();
            l.password->setEditText(vault.entries.value(key).toString());
            l.password->lineEdit()->setEchoMode(QLineEdit::Password);
            l.show->setText("显示");
            int idx = Paths{"zip", "rar", "7z"}.indexOf(a.at(2).toString());
            l.format->setCurrentIndex(a.at(1).toString() == "force" ? idx + 1 : 0);
        }
    }
    void saveProfile() {
        A arr;
        for (int i = 0; i < count; i++) {
            auto l = layers[i];
            int index = l.format->currentIndex();
            arr.append(A{vault.add(l.password->currentText()), index ? "force" : "auto",
                         Paths{"zip", "zip", "rar", "7z"}.at(index)});
        }
        vault.presets[S::number(count)] = arr;
        if (!vault.persist())
            message("DPAPI 密码库写入失败");
        else {
            refreshChoices();
            persist();
            announce(S("已保存 %1 层配置").arg(count));
        }
    }

    bool loadingHistory = false;
    void restoreHistory(qint64 time = LLONG_MAX, qint64 rowId = LLONG_MAX) {
        QSqlQuery q(store.db);
        q.prepare("SELECT source,result,recorded_at,rowid FROM tasks WHERE (recorded_at,rowid)<(?,?) "
                  "ORDER BY recorded_at DESC,rowid DESC LIMIT 128");
        q.addBindValue(time);
        q.addBindValue(rowId);
        if (!q.exec()) {
            loadingHistory = false;
            return;
        }
        int rows = 0;
        while (q.next()) {
            ++rows;
            time = q.value(2).toLongLong();
            rowId = q.value(3).toLongLong();
            S p = norm(q.value(0).toString());
            if (!items.contains(p)) {
                results[p] = QJsonDocument::fromJson(q.value(1).toByteArray()).object();
                item(p, false);
            }
        }
        num->setText(S::number(items.size()));
        loadingHistory = rows == 128;
        if (loadingHistory)
            QTimer::singleShot(8, this, [this, time, rowId] { restoreHistory(time, rowId); });
    }
    void rememberSelection(const S &path) {
        // A newly selected file may have a result in a page we have not displayed yet.
        if (loadingHistory) {
            QSqlQuery q(store.db);
            q.prepare("SELECT result FROM tasks WHERE archive_key=?");
            q.addBindValue(pathWin(path).toLower());
            if (q.exec() && q.next()) {
                results[path] = QJsonDocument::fromJson(q.value(0).toByteArray()).object();
                return;
            }
        }
        store.record(path);
    }
    void item(S p, bool first = true) {
        if (!items.contains(p)) {
            auto it = new QListWidgetItem;
            it->setToolTip(pathWin(p));
            it->setData(Qt::UserRole, p);
            items[p] = it;
            list->insertItem(first ? 0 : list->count(), it);
        }
        J result = results.value(p);
        S mark = "○";
        if (result.contains("ok"))
            mark = result["cancelled"].toBool() ? "−" : result["error"].toBool() ? "×" : "✓";
        if (jobs.contains(p) && !completed.contains(p))
            mark = runningFiles.contains(p) ? "▶" : "◷";
        items[p]->setText(mark + "   " + basename(p));
    }
    void forget(S p) {
        if (p.isEmpty() || (jobs.contains(p) && !completed.contains(p)))
            return;
        pending.removeAll(p);
        jobs.remove(p);
        results.remove(p);
        completed.removeAll(p);
        store.record(p, {}, true);
        if (active == p)
            active.clear();
        delete items.take(p);
        refresh();
    }
    void choose() {
        auto paths = QFileDialog::getOpenFileNames(
            this, "选择一个或多个文件", {},
            "全部文件 (*);;压缩与加密文件 (*.enc *.pea *.zip *.7z *.rar *.mp4 *.001)");
        if (!paths.isEmpty())
            add(paths);
    }
    void dragEnterEvent(QDragEnterEvent *e) override {
        if (e->mimeData()->hasUrls())
            e->acceptProposedAction();
    }
    void dropEvent(QDropEvent *e) override {
        Paths files;
        for (auto url : e->mimeData()->urls())
            if (url.isLocalFile())
                files << url.toLocalFile();
        add(files);
        e->acceptProposedAction();
    }
    void add(Paths paths, bool quick = false) {
        if (paths.isEmpty() || closing)
            return;
        ++scans;
        announce("正在检查所选文件…");
        auto watcher = new QFutureWatcher<Paths>(this);
        connect(watcher, &QFutureWatcher<Paths>::finished, this, [this, watcher, quick] {
            --scans;
            auto files = watcher->result();
            watcher->deleteLater();
            if (closing)
                return;
            Paths accept;
            for (auto p : files)
                if (!jobs.contains(p) || completed.contains(p))
                    accept << p;
            if (accept.isEmpty()) {
                announce("未找到可加入的文件，或任务已在队列中。");
                return;
            }
            announce("");
            if (quick) {
                enqueue(accept);
                return;
            }
            store.db.transaction();
            QSet<S> seen(pending.begin(), pending.end());
            for (auto p : accept) {
                if (!seen.contains(p)) {
                    pending << p;
                    seen.insert(p);
                }
                if (!items.contains(p))
                    rememberSelection(p);
                item(p);
            }
            store.db.commit();
            list->setCurrentItem(items[accept.first()]);
            active = accept.first();
            refresh();
        });
        watcher->setFuture(QtConcurrent::run([paths] {
            Paths files;
            QSet<S> seen;
            auto take = [&](S p) {
                p = norm(p);
                if (continuation(p) || seen.contains(p.toLower()))
                    return;
                seen.insert(p.toLower());
                files << p;
            };
            for (auto p : paths) {
                QFileInfo info(p);
                if (info.isFile())
                    take(info.absoluteFilePath());
                else if (info.isDir()) {
                    for (auto f : QDir(p).entryInfoList(QDir::Files | QDir::NoSymLinks)) {
                        S file = f.absoluteFilePath();
                        if (!terminal(file) &&
                            (volume(file) || Paths{"zip", "7z", "rar", "enc", "pea"}.contains(suffix(file)) ||
                             !findKind(file).isEmpty() || embedded(file) > 0))
                            take(file);
                    }
                }
            }
            return files;
        }));
    }
    void submit() {
        Paths files = pending;
        if (files.isEmpty() && !active.isEmpty() && (!jobs.contains(active) || completed.contains(active)))
            files << active;
        if (files.isEmpty())
            return;
        pending.clear();
        enqueue(files);
    }
    void enqueue(Paths files) {
        persist();
        Plan p;
        p.tools = tools;
        p.pref = keys.at(engine->currentIndex());
        p.history = vault.choices();
        p.ratio = cfg["ratio_hint"].toDouble(3);
        for (int i = 0; i < count; i++) {
            p.passwords << layers[i].password->currentText();
            p.formats << Paths{"", "zip", "rar", "7z"}.at(layers[i].format->currentIndex());
        }
        p.verify = flags["verify_final"]->isChecked();
        p.keep = flags["keep_final_only"]->isChecked();
        p.organize = flags["organize_final"]->isChecked();
        p.group = flags["group_final_output"]->isChecked();
        p.jpg = flags["delete_final_jpg"]->isChecked();
        p.open = flags["auto_open_result"]->isChecked();
        p.target = target->text().trimmed().isEmpty() ? S() : norm(target->text().trimmed());
        S select;
        store.db.transaction();
        for (auto f : files) {
            if (jobs.contains(f) && !completed.contains(f))
                continue;
            if (select.isEmpty())
                select = f;
            pending.removeAll(f);
            completed.removeAll(f);
            results.remove(f);
            p.root = scratch->text().trimmed().isEmpty() ? QFileInfo(f).absolutePath()
                                                         : norm(scratch->text().trimmed());
            p.source = f;
            auto job = std::make_shared<Task>();
            job->plan = p;
            jobs[f] = job;
            waiting << f;
            store.record(f);
            item(f);
        }
        store.db.commit();
        if (!select.isEmpty()) {
            active = select;
            list->setCurrentItem(items[active]);
        }
        pump();
        refresh();
    }
    int running() const { return jobs.size() - completed.size() - waiting.size(); }
    void pump() {
        while (runningFiles.size() < 2 && !waiting.isEmpty()) {
            auto f = waiting.takeFirst();
            runningFiles.insert(f);
            auto job = jobs[f];
            item(f);
            pool.start([job] { job->work(); });
        }
        if (!runningFiles.isEmpty())
            pulse.start();
        else {
            pulse.stop();
            if (closing)
                QTimer::singleShot(0, this, &QWidget::close);
        }
    }
    void stopOne() {
        auto job = jobs.value(active);
        if (!job || completed.contains(active))
            return;
        job->stop = true;
        if (waiting.removeOne(active)) {
            job->finished = true;
            job->cancelled = true;
            job->status = "已取消";
            runningFiles.insert(active);
            poll();
        }
    }
    void poll() {
        bool dirty = false;
        for (auto f : runningFiles.values()) {
            auto job = jobs.value(f);
            {
                std::lock_guard lock(job->mutex);
                if (!job->finished)
                    continue;
            }
            runningFiles.remove(f);
            completed << f;
            dirty = true;
            if (job->learnedRatio > 0)
                cfg["ratio_hint"] = job->learnedRatio;
            J r{{"ok", job->done},
                {"total", int(job->plan.formats.size())},
                {"open_dir", job->output},
                {"cancelled", job->cancelled},
                {"error", job->failed},
                {"error_code", job->code},
                {"verified_files", job->verified},
                {"message", job->detail}};
            results[f] = r;
            store.record(f, r);
            item(f);
            if (!job->learned.isEmpty()) {
                for (auto it = job->learned.crbegin(); it != job->learned.crend(); ++it)
                    vault.add(*it);
                if (!vault.persist())
                    announce("密码无法保存，检查 Windows 用户权限。");
                refreshChoices();
            }
            job->plan.history.clear();
            job->plan.passwords.clear();
            job->learned.clear();
            if (job->plan.open && !job->failed && !job->cancelled)
                reveal(job->output);
            if (job->code == "ERR_PEA_MISSING" && !closing)
                QTimer::singleShot(0, this, [this] {
                    if (ask("解密 PEA 需要 PeaZip，打开官方下载页面？"))
                        QDesktopServices::openUrl(QUrl("https://peazip.github.io/peazip-64bit.html"));
                });
        }
        while (completed.size() > 50)
            jobs.remove(completed.takeFirst());
        if (dirty) {
            pump();
            refresh();
        } else if (!isMinimized() || viewer) {
            auto j = jobs.value(active);
            if (j && j->needsPaint.load())
                refreshProgress(j, results.value(active));
        }
        const int interval = isMinimized() && !viewer && waiting.isEmpty() ? 400 : 100;
        if (pulse.interval() != interval)
            pulse.setInterval(interval);
    }
    void refresh() {
        auto j = jobs.value(active);
        const auto r = results.value(active);
        metrics->setVisible(j || !r.isEmpty());
        icon->setVisible(!j && r.isEmpty());
        bool busy = j && !completed.contains(active);
        bool ready = !pending.isEmpty();
        clear->setVisible(ready);
        open->setVisible(!r["open_dir"].toString().isEmpty());
        start->setEnabled(!closing && (ready || (!active.isEmpty() && !busy)));
        start->setText(ready && pending.size() > 1 ? S("开始解压  ·  %1").arg(pending.size()) : "开始解压");
        cancel->setEnabled(busy);
        S title = active.isEmpty() ? "拖入文件或文件夹，开始解压" : basename(active);
        if (ready && pending.size() > 1)
            title = S("已选 %1 个文件    ·    ").arg(pending.size()) + title;
        selection->setText(title);
        selection->setToolTip(title);
        S path = active.isEmpty() ? "支持 ZIP、7z、RAR、ENC、PEA 和 MP4 内嵌压缩包" : pathWin(active);
        hint->setText(hint->fontMetrics().elidedText(path, Qt::ElideMiddle, qMax(440, hint->width())));
        hint->setToolTip(path);
        counter->setText(S("%1 运行  ·  %2 排队").arg(running()).arg(waiting.size()));
        num->setText(S::number(items.size()));
        refreshProgress(j, r);
    }
    void refreshProgress(const Job &j, const J &r) {
        S logDelta;
        bool updateLog = false;
        bool append = false;
        S state = "就绪", rate, description;
        int n = 0, all = 0, percent = 0, overall = 0;
        if (j) {
            std::lock_guard lock(j->mutex);
            j->needsPaint = false;
            state = j->status;
            rate = j->speed;
            n = j->layer;
            all = j->plan.formats.size();
            percent = j->percent;
            if (viewer && (viewedTask != active || viewed != j->logVersion)) {
                updateLog = true;
                append = viewedTask == active && viewed >= 0 && displayedGeneration == j->logGeneration
                         && displayedLength <= j->log.size();
                logDelta = append ? j->log.mid(displayedLength) : j->log;
                displayedLength = j->log.size();
                displayedGeneration = j->logGeneration;
                viewedTask = active;
                viewed = j->logVersion;
            }
        } else if (!r.isEmpty()) {
            n = r["ok"].toInt();
            all = r["total"].toInt();
            state = r["error"].toBool() ? "解压失败" : r["cancelled"].toBool() ? "已取消" : "已完成";
            if (state == "已完成")
                percent = 100;
        }
        // Never lay out the log document while holding the worker's mutex.
        if (updateLog) {
            auto scroll = viewer->verticalScrollBar();
            int old = scroll->value();
            bool follow = old == scroll->maximum();
            if (append) {
                QTextCursor cursor(viewer->document());
                cursor.movePosition(QTextCursor::End);
                cursor.insertText(logDelta);
            } else {
                viewer->setPlainText(logDelta);
            }
            scroll->setValue(follow ? scroll->maximum() : old);
        }
        if (!j && viewer && viewed != -2) {
            viewer->setPlainText("本次会话中没有该任务的日志。");
            viewed = -2;
        }
        if (all > 0)
            overall = state == "已完成" ? 100 : qBound(0, (100 * (n - 1) + percent) / all, 100);
        if (!r.isEmpty()) {
            description = r["message"].toString();
            if (r["verified_files"].toInt())
                description = S("SHA-256 校验通过   ·   %1 个文件").arg(r["verified_files"].toInt());
        }
        tip->setText(description);
        tip->setVisible(!description.isEmpty());
        status->setText(state);
        speed->setText(rate);
        part->setValue(percent);
        total->setValue(overall);
        progressText->setText((all ? S("第 %1 / %2 层     ").arg(n).arg(all) : "") + S::number(overall) +
                              "%");
    }
    void closeEvent(QCloseEvent *e) override {
        if (running() || waiting.size()) {
            e->ignore();
            if (!closing && ask("仍有解压任务，取消全部并退出？")) {
                closing = true;
                for (auto j : jobs)
                    j->stop = true;
                for (auto f : waiting) {
                    runningFiles.insert(f);
                    jobs[f]->finished = true;
                    jobs[f]->cancelled = true;
                }
                waiting.clear();
                poll();
            }
            return;
        }
        persist();
        e->accept();
    }

    void updateEngines() {
        Paths lines;
        for (auto k : tools.keys())
            lines << k + "   " + pathWin(tools[k]);
        engine->setToolTip(lines.join("\n"));
    }
    void engines() {
        QDialog d(this);
        d.setWindowTitle("解压引擎");
        d.resize(630, 320);
        auto l = panel(&d);
        l->addWidget(label("已检测到的引擎", "title"));
        auto info = new QPlainTextEdit(engine->toolTip());
        info->setReadOnly(true);
        l->addWidget(info);
        auto edit = new QLineEdit(cfg["engine"].toString());
        edit->setPlaceholderText("手动指定受信任的引擎 EXE");
        edit->setClearButtonEnabled(true);
        l->addWidget(edit);
        auto r = row(l);
        button(r, "选择引擎", [&] {
            auto p = QFileDialog::getOpenFileName(&d, "选择解压引擎", {}, "应用程序 (*.exe)");
            if (!p.isEmpty())
                edit->setText(p);
        });
        button(r, "恢复自动检测", [&] {
            edit->clear();
            engine->setCurrentIndex(0);
        });
        r->addStretch();
        button(
            r, "保存并检测",
            [&] {
                S p = edit->text();
                if (!p.isEmpty() &&
                    (!QFileInfo(p).isFile() || engineKey(p).isEmpty() || suffix(p) != "exe")) {
                    message("请选择受支持的解压引擎");
                    return;
                }
                cfg["engine"] = p;
                tools = discover(p);
                updateEngines();
                if (keys.contains(engineKey(p)))
                    engine->setCurrentIndex(keys.indexOf(engineKey(p)));
                persist();
                d.accept();
            },
            "action");
        d.exec();
    }
    void settings() {
        QDialog d(this);
        d.setWindowTitle("设置");
        d.setMinimumWidth(500);
        auto l = panel(&d, 22, 12);
        l->addWidget(label("外观与布局", "title"));
        Paths codes{"system", "light", "dark", "eye", "warm", "ocean", "violet", "image"};
        auto themes = new QComboBox;
        themes->addItems({"跟随系统", "云白", "深色", "护眼绿", "暖阳橙", "海洋蓝", "紫夜", "自定义背景"});
        themes->setCurrentIndex(qMax(0, codes.indexOf(cfg["theme"].toString("light"))));
        l->addWidget(themes);
        auto r = row(l);
        auto image = new QLineEdit(cfg["custom_image"].toString());
        image->setPlaceholderText("自定义背景图片");
        r->addWidget(image);
        button(r, "选图", [&] {
            auto p =
                QFileDialog::getOpenFileName(&d, "选择背景", {}, "背景图 (*.png *.jpg *.jpeg *.bmp *.webp)");
            if (!p.isEmpty()) {
                image->setText(p);
                themes->setCurrentIndex(7);
            }
        });
        Paths modes{"cover", "banner", "contain", "tile", "off"};
        auto mode = new QComboBox;
        mode->addItems({"铺满窗口", "顶部横幅", "完整显示", "平铺", "不显示"});
        mode->setCurrentIndex(qMax(0, modes.indexOf(cfg["image_mode"].toString())));
        r = row(l);
        r->addWidget(mode);
        auto slider = [&](S title, S key) {
            r->addWidget(label(title));
            auto b = new QSpinBox;
            b->setRange(0, 100);
            b->setSuffix("%");
            b->setValue(cfg[key].toInt());
            r->addWidget(b);
            return b;
        };
        auto dim = slider("压暗", "image_dim"), blend = slider("混合", "image_blend");
        auto font = QFont(cfg["font_ui"].toString("Microsoft YaHei UI"), cfg["font_ui_size"].toInt(10));
        font.setBold(cfg["font_ui_bold"].toBool());
        QFont mono(cfg["font_log"].toString("Consolas"), cfg["font_log_size"].toInt(10));
        r = row(l);
        button(r, "界面字体", [&] {
            bool ok;
            auto f = QFontDialog::getFont(&ok, font, &d);
            if (ok)
                font = f;
        });
        button(r, "日志字体", [&] {
            bool ok;
            auto f = QFontDialog::getFont(&ok, mono, &d);
            if (ok)
                mono = f;
        });
        l->addSpacing(8);
        l->addWidget(label("密码与记录", "title"));
        l->addWidget(label(S("Windows DPAPI 加密保存   ·   %1 个密码").arg(vault.entries.size()), "muted"));
        r = row(l);
        button(r, "清空密码库", [&] {
            if (ask("清空4.0 版的历史密码和所有存档密码？格式设置将保留。")) {
                vault.clear();
                for (auto a : layers)
                    a.password->setEditText("");
                refreshChoices();
                if (!vault.persist())
                    message("未能写入密码库");
                else
                    message("已清空4.0 版密码库");
            }
        });
        button(r, "打开数据目录", [] { reveal(baseDir()); });
        button(r, "解压引擎", [this] { engines(); });
        l->addWidget(label("4.0 版单独保存设置。右键菜单可在工作区开启或移除。", "muted"));
        r = row(l);
        r->addStretch();
        button(r, "取消", [&] { d.reject(); });
        button(
            r, "保存设置",
            [&] {
                cfg["theme"] = codes[themes->currentIndex()];
                cfg["custom_image"] = image->text();
                cfg["image_mode"] = modes[mode->currentIndex()];
                cfg["image_dim"] = dim->value();
                cfg["image_blend"] = blend->value();
                cfg["font_ui"] = font.family();
                cfg["font_ui_size"] = font.pointSize();
                cfg["font_ui_bold"] = font.bold();
                cfg["font_log"] = mono.family();
                cfg["font_log_size"] = mono.pointSize();
                theme();
                persist();
                d.accept();
            },
            "action");
        d.exec();
    }
    S currentLog() {
        auto j = jobs.value(active);
        if (!j)
            return {};
        std::lock_guard lock(j->mutex);
        return j->log;
    }
    void logs() {
        QDialog d(this);
        d.setWindowTitle("运行日志");
        d.resize(760, 510);
        auto l = panel(&d);
        auto choose = new QComboBox;
        for (int i = 0; i < list->count(); i++) {
            S p = list->item(i)->data(Qt::UserRole).toString();
            if (jobs.contains(p))
                choose->addItem(basename(p), p);
        }
        l->addWidget(choose);
        viewed = -1;
        viewer = new QPlainTextEdit;
        viewer->setReadOnly(true);
        viewer->setFont(QFont(cfg["font_log"].toString("Consolas"), cfg["font_log_size"].toInt(10)));
        l->addWidget(viewer);
        choose->setCurrentIndex(choose->findData(active));
        connect(choose, &QComboBox::currentIndexChanged, &d,
                [&] { list->setCurrentItem(items.value(choose->currentData().toString())); });
        auto r = row(l);
        button(r, "清理已保存日志", [&] {
            QDir dir(baseDir() + "/logs");
            auto names = dir.entryList({"*.log"}, QDir::Files | QDir::NoSymLinks);
            if (names.isEmpty()) {
                message("4.0 版日志目录为空。");
                return;
            }
            if (!reparse(dir.path()) && ask(S("删除4.0 版日志目录中的 %1 个日志文件？").arg(names.size())))
                for (auto f : names)
                    dir.remove(f);
        });
        r->addStretch();
        button(r, "复制", [&] { qApp->clipboard()->setText(viewer->toPlainText()); });
        button(
            r, "导出日志",
            [&] {
                auto data = currentLog();
                if (data.isEmpty()) {
                    message("当前任务没有日志");
                    return;
                }
                QDir().mkpath(baseDir() + "/logs");
                S file = QFileDialog::getSaveFileName(
                    &d, "导出日志",
                    baseDir() + "/logs/" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss") + ".log",
                    "日志 (*.log)");
                if (!file.isEmpty() && !save(file, data.toUtf8()))
                    message("保存失败");
            },
            "action");
        refresh();
        d.exec();
        viewer = nullptr;
    }
    QNetworkReply *request(S url, const J &data = {}) {
        QNetworkRequest req{QUrl(url)};
        req.setTransferTimeout(12000);
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        req.setRawHeader("User-Agent", "MultiExtract-Client/1.0");
        req.setRawHeader("Content-Type", "application/json; charset=utf-8");
        auto r = data.isEmpty() ? web.get(req) : web.post(req, json(data));
        connect(r, &QNetworkReply::finished, r, &QObject::deleteLater);
        return r;
    }
    void checkUpdate(bool interactive, bool github = false) {
        auto r = request(github ? "https://api.github.com/repos/jigongke/MultiExtract/releases/latest" : "https://hk1.jegongke.top:9443/api/v1/update");
        connect(r, &QNetworkReply::finished, this, [=, this] {
            J response = QJsonDocument::fromJson(r->readAll()).object();
            if (!github && (r->error() || QVersionNumber::fromString(response["release"].toObject()["version"].toString()) < QVersionNumber(4, 0, 0))) {
                checkUpdate(interactive, true);
                return;
            }
            if (r->error()) {
                if (interactive)
                    message("检查更新失败，请检查网络");
                return;
            }
            J value = response["release"].toObject();
            if (github) {
                value = J{{"version", response["tag_name"].toString().mid(1)},
                          {"url", response["html_url"]}, {"notes", response["body"]}};
            }
            S version = value["version"].toString();
            S url = value["url"].toString();
            if (!version.contains(QRegularExpression(R"(^\d+\.\d+\.\d+$)")) ||
                url != "https://github.com/jigongke/MultiExtract/releases/tag/v" + version) {
                if (interactive)
                    message("未找到可用的正式版公告");
                return;
            }
            link = url;
            if (QVersionNumber::fromString(version) < QVersionNumber(4, 0, 0)) {
                if (interactive) message("当前已是最新版本");
                return;
            }
            notes = value["notes"].toString().left(3000);
            if (QVersionNumber::fromString(version) > QVersionNumber(4, 0, 0))
                announce("正式版 " + version + " 已发布，点击「帮助与更新」查看。");
            if (interactive && ask("最新正式版 " + version + "\n\n" + notes + "\n\n打开 GitHub 发布页？"))
                QDesktopServices::openUrl(QUrl(link));
        });
    }
    void feedback() {
        QDialog d(this);
        d.setWindowTitle("问题反馈");
        d.resize(560, 430);
        auto l = panel(&d);
        l->addWidget(label("遇到了什么问题？", "title"));
        auto desc = new QPlainTextEdit;
        desc->setPlaceholderText("请填写操作步骤、预期和实际结果，请勿填写密码。");
        l->addWidget(desc);
        S code = results.value(active)["error_code"].toString(), log = currentLog();
        auto err = new QCheckBox("附带错误码 " + code);
        err->setChecked(!code.isEmpty());
        err->setEnabled(!code.isEmpty());
        l->addWidget(err);
        auto attach = new QCheckBox("附带本次任务日志（可能含文件名及本机路径）");
        attach->setChecked(!log.isEmpty());
        attach->setEnabled(!log.isEmpty());
        l->addWidget(attach);
        auto reply = new QLineEdit;
        reply->setReadOnly(true);
        reply->setPlaceholderText("提交成功后可复制查询编号");
        l->addWidget(reply);
        auto row1 = row(l);
        S host = "https://multiextract-sg-stage.go.altare.global";
        button(row1, "查看工单", [host] { QDesktopServices::openUrl(QUrl(host + "/tickets")); });
        button(row1, "复制编号", [reply] {
            if (reply->text().startsWith("ME-"))
                qApp->clipboard()->setText(reply->text());
        });
        row1->addStretch();
        auto submit = new QPushButton("发送反馈");
        submit->setObjectName("action");
        row1->addWidget(submit);
        S reportId = id();
        connect(submit, &QPushButton::clicked, &d, [&] {
            S text = desc->toPlainText().trimmed();
            if (text.isEmpty() || text.size() > 4000) {
                message("请填写 1 至 4000 字的问题描述");
                return;
            }
            J data{{"id", reportId}, {"description", text}, {"version", "4.0.0"}};
            if (err->isChecked())
                data["error"] = code;
            if (attach->isChecked())
                data["log"] = log.right(32000);
            submit->setEnabled(false);
            reply->setText("正在提交…");
            auto r = request(host + "/api/v1/feedback", data);
            connect(r, &QNetworkReply::finished, &d, [=] {
                J result = QJsonDocument::fromJson(r->readAll()).object();
                if (!r->error() && result["id"].toString() == reportId &&
                    !result["ticket"].toString().isEmpty()) {
                    reply->setText(result["ticket"].toString());
                    reply->selectAll();
                    submit->setText("已提交");
                } else {
                    reply->setText("提交未确认，请检查网络后重试");
                    submit->setEnabled(true);
                }
            });
        });
        d.exec();
    }
    void help() {
        QDialog d(this);
        d.setWindowTitle("帮助与更新");
        auto l = panel(&d, 25);
        l->addWidget(label("破壳解压   /   4.0.0 正式版", "title"));
        l->addWidget(label(
            "Ctrl+O  添加文件      Ctrl+Enter  开始      Esc  取消当前任务\nCtrl+,  设置      Delete  "
            "移除任务记录      Ctrl+Q  "
            "退出\n\n分卷只需选择首卷。每个任务独立输出，最多并行两个任务。\n层数表示上限，未发现下一层会提前"
            "结束。\n自动尝试已保存的密码。使用 ENC 无需 Java，PEA 需要 PeaZip。\n\nERR_PASSWORD_WRONG   "
            "请检查密码和压缩包完整性\nERR_PROCESS_START_FAILED   检查权限或更换引擎\nERR_ENGINE_NOT_FOUND   "
            "安装引擎或指定 EXE 路径\nERR_DECRYPTION_FAILED   核对加密文件、格式和磁盘空间\nERR_UNSAFE_PATH  "
            " 输出包含不安全路径或链接\nERR_OUTPUT_VERIFY_FAILED   请保留原始文件并重新解压"));
        auto r = row(l);
        button(r, "检查正式版更新", [this] { checkUpdate(true); });
        button(r, "反馈问题", [this] { feedback(); });
        d.exec();
    }
};
