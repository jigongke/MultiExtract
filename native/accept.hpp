inline int acceptance(QApplication &app, Paths args) {
    if (args.size() != 1 || !QFileInfo(args.first() + "/accept.marker").exists())
        return 3;
    S root = args.first();
    qputenv("APPDATA", root.toLocal8Bit());
    Window w(true);
    w.setAttribute(Qt::WA_DontShowOnScreen);
    w.show();
    QFile log(root + "/report.txt");
    log.open(QIODevice::WriteOnly);
    auto report = [&](S s) {
        log.write((s + "\n").toUtf8());
        log.flush();
    };
    auto wait = [&](std::function<bool()> pred, int ms) {
        QElapsedTimer t;
        t.start();
        while (!pred() && t.elapsed() < ms) {
            app.processEvents();
            QThread::msleep(5);
        }
        app.processEvents();
        return pred();
    };
    wait([] { return false; }, 250);
    w.grab().save(root + "/main.png");
    QFile known(root + "/abc.txt");
    if (!known.open(QIODevice::NewOnly | QIODevice::WriteOnly) || known.write("abc") != 3)
        return 19;
    known.close();
    Task digestTest;
    B hashBuffer(2, Qt::Uninitialized);
    for (const auto &sig : {B::fromHex("377abcaf271c"), B::fromHex("526172211a07")}) {
        for (int len = 0; len <= 96; ++len) {
            B test(len, sig[0]);
            for (int start = 0; start <= len; ++start) {
                auto data = test;
                data.replace(start, qMin(6, len-start), sig.first(qMin(6, len-start)));
                if (signatureOffset(data, sig) != data.indexOf(sig)) return 31;
            }
        }
        for (int split = 1; split <= 5; ++split) {
            S name = root + "/boundary.mp4";
            auto offset = 4194304 - split;
            if (!save(name, B(offset, 'x') + sig)) return 32;
            auto hit = probe(name, digestTest, true);
            if (hit.offset != offset || hit.kind != magic(sig)) return 33;
        }
    }
    report("signature scan passed including 4 MiB boundaries");
    if (digestTest.hash(known.fileName(), hashBuffer).toHex() !=
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        return 20;
    if (w.part->value() != 0 || w.start->isEnabled())
        return 13;
    w.loadProfile(5);
    w.expand(true);
    w.resize(1040, 940);
    wait([] { return false; }, 150);
    if (RamZip::limitMiB != -1) return 34;
    w.ramMode->setCurrentIndex(1);
    w.ramLimit->setValue(0.25);
    w.persist();
    if (RamZip::limitMiB != 256 || readJson(baseDir()+"/config.json")["ram_gib"].toDouble()!=0.25) return 35;
    {
        RamZip first(1LL<<20), oversized(257LL<<20), shared(256LL<<20);
        if (!first.ready() || oversized.ready() || shared.ready()) return 36;
        w.ramMode->setCurrentIndex(2);
        if (RamZip(4096).ready() || !first.ready()) return 37;
    }
    w.ramMode->setCurrentIndex(1);
    w.ramLimit->setValue(4.5);
    if (RamZip::limitMiB!=4608 || !RamZip(4096).ready()) return 38;
    wait([] { return false; }, 80);
    w.grab().save(root + "/expanded.png");
    w.ramMode->setCurrentIndex(0);
    report("RAM settings, shared limit, disk fallback and persistence passed");
    w.setMini(true);
    wait([] { return false; }, 120);
    w.grab().save(root + "/mini.png");
    w.setMini(false);
    w.switchTheme->click();
    w.expand(false);
    w.loadProfile(2);
    w.layers[0].password->setEditText("fixture");
    w.vault.presets["2"] = A{A{w.vault.add("fixture"), "auto", "zip"}};
    report(w.vault.persist() ? "DPAPI saved" : "DPAPI unavailable");
    Vault same;
    same.load();
    if (!same.choices().contains("fixture"))
        return 7;
    w.loadProfile(2);
    if (w.layers[0].password->currentText() != "fixture")
        return 8;
    w.scratch->setText(root + "/scratch");
    w.target->setText(root + "/out");
    w.flags["verify_final"]->setChecked(true);
    w.add({root + "/inputs"});
    if (!wait([&] { return w.scans == 0; }, 3000) || w.pending.size() != 5)
        return 4;
    w.clear->click();
    if (!w.pending.empty() || w.start->isEnabled())
        return 11;
    w.add({root + "/inputs"});
    wait([&] { return w.scans == 0; }, 3000);
    w.start->click();
    report(S("Running %1 waiting %2").arg(w.running()).arg(w.waiting.size()));
    if (w.running() != 2 || w.waiting.size() != 3)
        return 12;
    w.list->setCurrentItem(w.items[w.waiting.last()]);
    w.cancel->click();
    w.list->setCurrentItem(w.items[w.jobs.firstKey()]);
    w.resize(1040, 695);
    app.processEvents();
    w.grab().save(root + "/busy.png");
    QTimer heartbeat;
    int worst = 0;
    QElapsedTimer beat;
    beat.start();
    QObject::connect(&heartbeat, &QTimer::timeout, &w, [&] { worst = qMax<int>(worst, beat.restart()); });
    heartbeat.start(16);
    if (!wait([&] { return w.completed.size() == 5; }, 50000))
        return 5;
    report("largest timer interval (ms) " + S::number(worst));
    int ok = 0, cancelled = 0;
    for (auto j : w.jobs) {
        report(j->status + " " + j->detail);
        if (j->verified == 1)
            ++ok;
        if (j->cancelled)
            ++cancelled;
    }
    if (qEnvironmentVariableIsSet("ME_UI_SAMPLE")) {
        S file = norm(qEnvironmentVariable("ME_UI_SAMPLE"));
        Paths secrets = qEnvironmentVariable("ME_SAMPLE").split('|');
        w.loadProfile(4);
        for (int i=0;i<4;i++) w.layers[i].password->setEditText(secrets.value(i));
        w.target->setText(root+"/real");
        w.enqueue({file});
        if (!wait([&]{auto j=w.jobs[file];std::lock_guard lock(j->mutex);return j->layer>0;}, 3000)) return 15;
        w.stopOne();
        if (!wait([&]{return w.completed.contains(file);}, 6000) || !w.jobs[file]->cancelled) return 16;
        report("running cancellation passed");
        worst=0;
        beat.restart();
        QElapsedTimer elapsed; elapsed.start();
        w.enqueue({file});
        S last;
        if (!wait([&]{
            auto j = w.jobs[file];
            S current;
            {
                std::lock_guard lock(j->mutex);
                current = S::number(j->layer) + " " + j->status;
            }
            if (current != last) {
                report(S::number(elapsed.elapsed())+" ms "+current);
                last=current;
            }
            return w.completed.contains(file);
        }, 240000)) return 17;
        report(S("real sample %1 files, %2 ms, maximum interval %3 ms").arg(w.jobs[file]->verified).arg(elapsed.elapsed()).arg(worst));
        if(w.jobs[file]->verified!=469)return 18;
        w.forget(file);
    }
    w.loadProfile(3);
    w.expand(true);
    w.resize(920, 580);
    wait([] { return false; }, 70);
    if (!w.start->isVisible() || w.start->mapTo(&w, QPoint()).y() + w.start->height() > w.height())
        return 14;
    w.persist();
    if (qEnvironmentVariableIsSet("ME_CHECK_SERVICE")) {
        w.checkUpdate(false);
        bool notified = wait([&] { return !w.link.isEmpty(); }, 15500);
        report("update endpoint " + (notified ? w.link : "network unavailable"));
        auto req = w.request("https://multiextract-sg-stage.go.altare.global/tickets");
        int status = 0;
        QObject::connect(req, &QNetworkReply::finished, &w,
                         [&] { status = req->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(); });
        wait([&] { return status != 0; }, 15500);
        report("tickets GET " + S::number(status));
    }
    QSqlQuery query("SELECT count(*) FROM tasks", w.store.db);
    query.next();
    report("history " + query.value(0).toString());
    if (query.value(0).toInt() != 5) return 21;
    query.finish();
    // Equal timestamps must not drop or duplicate rows at a page boundary.
    if (!query.exec("WITH RECURSIVE i(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM i WHERE n<2048) "
                    "INSERT INTO tasks SELECT 'sample-'||n,'C:/sample-'||n,1000,NULL FROM i")) return 22;
    w.restoreHistory();
    if (!w.loadingHistory || w.items.size() > 133) return 23;
    if (!wait([&]{return !w.loadingHistory;},5000) || w.items.size()!=2053) return 24;
    report("history pagination passed, 2053 items");
    Canvas canvas;
    canvas.resize(512,320);
    canvas.mode = "cover";
    canvas.color = Qt::black;
    canvas.loadBackground(root+"/main.png");
    canvas.loadBackground(root+"/mini.png");
    if (!wait([&]{return !canvas.image.isNull();},3000)) return 25;
    canvas.grab();
    auto key = canvas.rendered.cacheKey();
    if (!key || canvas.image.size()!=QImage(root+"/mini.png").size()) return 26;
    canvas.grab();
    if (key!=canvas.rendered.cacheKey()) return 27;
    canvas.resize(480,300);
    canvas.grab();
    if (key==canvas.rendered.cacheKey()) return 28;
    report("background switch, cache and resize passed");
    QPlainTextEdit logs;
    auto example=std::make_shared<Task>();
    w.viewer=&logs;
    example->note("line 1");
    w.refreshProgress(example,{});
    example->note("line 2");
    w.refreshProgress(example,{});
    if (logs.toPlainText()!=example->log) return 29;
    for(int i=0;i<3200;i++) example->note(S(100,'a'));
    w.refreshProgress(example,{});
    if (logs.toPlainText()!=example->log) return 30;
    w.viewer=nullptr;
    report("incremental log and rollover passed");
    return ok == 4 && cancelled == 1 ? 0 : 6;
}
