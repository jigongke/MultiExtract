#pragma once
#include "zip.hpp"
#include "ram.hpp"
namespace peaUi {
inline S cls(HWND w) {
    wchar_t b[128] = {};
    GetClassNameW(w, b, 128);
    return S::fromWCharArray(b);
}
inline RECT bounds(HWND w) {
    RECT r{};
    GetWindowRect(w, &r);
    return r;
}
inline BOOL CALLBACK collect(HWND w, LPARAM arg) {
    reinterpret_cast<QList<HWND> *>(arg)->append(w);
    return TRUE;
}
inline bool prompt(HDESK desk, DWORD pid, S password, bool submitted) {
    QList<HWND> windows;
    EnumDesktopWindows(desk, collect, reinterpret_cast<LPARAM>(&windows));
    for (auto w : windows) {
        DWORD owner = 0;
        GetWindowThreadProcessId(w, &owner);
        if (owner != pid)
            continue;
        if (cls(w) == "#32770") {
            QList<HWND> texts;
            EnumChildWindows(w, collect, reinterpret_cast<LPARAM>(&texts));
            for (auto h : texts)
                if (cls(h) == "Static") {
                    wchar_t buf[512]{};
                    DWORD_PTR result{};
                    if (SendMessageTimeoutW(h, WM_GETTEXT, 512, LPARAM(buf), SMTO_ABORTIFHUNG, 100,
                                            &result) &&
                        S::fromWCharArray(buf).contains(
                            QRegularExpression("wrong password|invalid password length|密码错误",
                                               QRegularExpression::CaseInsensitiveOption)))
                        throw S("PASSWORD");
                }
            if (submitted)
                throw S("PASSWORD");
            throw S("Pea 无法解密，请检查密码、密钥文件和分卷");
        }
        QList<HWND> children;
        EnumChildWindows(w, collect, reinterpret_cast<LPARAM>(&children));
        for (auto edit : children)
            if (cls(edit) == "Edit" && (GetWindowLongW(edit, GWL_STYLE) & ES_PASSWORD)) {
                if (submitted)
                    return true;
                QList<HWND> buttons;
                for (auto b : children)
                    if (GetParent(b) == GetParent(edit) && cls(b) == "Button" && IsWindowEnabled(b) &&
                        bounds(b).top >= bounds(edit).bottom)
                        buttons << b;
                if (buttons.size() != 2)
                    continue;
                auto ok = bounds(buttons[0]).left < bounds(buttons[1]).left ? buttons[0] : buttons[1];
                DWORD_PTR result = 0;
                if (!SendMessageTimeoutW(edit, WM_SETTEXT, 0, LPARAM(wide(password)), SMTO_ABORTIFHUNG, 1000,
                                         &result) ||
                    !result)
                    throw S("Pea 密码输入失败");
                PostMessageW(ok, WM_LBUTTONDOWN, 1, MAKELPARAM(5, 5));
                PostMessageW(ok, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
                return true;
            }
    }
    return false;
}
} // namespace peaUi
inline int Task::run(S exe, Paths args, S cwd, S secret, qint64 expected, bool pea) {
    check();
    S deskName = "ME-" + id();
    HDESK desk = pea ? CreateDesktopW(wide(deskName), nullptr, nullptr, 0, GENERIC_ALL, nullptr) : nullptr;
    if (pea && !desk)
        throw S("Pea 后台桌面创建失败");
    auto closeDesk = qScopeGuard([&] {
        if (desk)
            CloseDesktop(desk);
    });
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    bool killTree =
        job && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
    QProcess proc;
    proc.setWorkingDirectory(cwd);
    proc.setProcessChannelMode(QProcess::MergedChannels);
    proc.setStandardInputFile(QProcess::nullDevice());
    proc.setCreateProcessArgumentsModifier([&](QProcess::CreateProcessArguments *a) {
        a->flags |= CREATE_NO_WINDOW;
        if (pea)
            a->startupInfo->lpDesktop = const_cast<LPWSTR>(wide(deskName));
    });
    bool enc = !secret.isEmpty() && !pea;
    if (enc) {
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert("_MULTIEXTRACT_SSE_PASSPHRASE", secret);
        proc.setProcessEnvironment(env);
    }
    auto guard = qScopeGuard([&] {
        if (job)
            CloseHandle(job);
        if (proc.state() != QProcess::NotRunning) {
            proc.kill();
            proc.waitForFinished(5000);
        }
    });
    proc.start(exe, args);
    if (!proc.waitForStarted(6000)) {
        note("无法启动 " + basename(exe) + " · " + proc.errorString());
        return -10;
    }
    if (killTree) {
        auto handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, proc.processId());
        if (handle) {
            AssignProcessToJobObject(job, handle);
            CloseHandle(handle);
        }
    }
    QElapsedTimer time;
    time.start();
    HANDLE monitor = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, proc.processId());
    auto closeMonitor = qScopeGuard([&] {
        if (monitor)
            CloseHandle(monitor);
    });
    qint64 lastPoll = 0;
    int reported = -1;
    S rate;
    bool submitted = false, confirmed = expected < 0;
    qint64 sentAt = 0;
    B tail, partial;
    static const QRegularExpression percent(R"((\d{1,3})%)");
    static const QRegularExpression off(R"((?:^|[\r\n])Offset = (\d+)\s*(?:[\r\n]|$))");
    do {
        proc.waitForFinished(80);
        check();
        if (time.elapsed() > 10800000)
            fail("ERR_TIMEOUT", "解压超时");
        if (pea && proc.state() == QProcess::Running) {
            if (peaUi::prompt(desk, proc.processId(), secret, submitted)) {
                if (!submitted) {
                    submitted = true;
                    sentAt = time.elapsed();
                } else if (time.elapsed() - sentAt > 8000)
                    return -11;
            }
        }
        if (monitor && !enc && time.elapsed() - lastPoll >= 350) {
            lastPoll = time.elapsed();
            IO_COUNTERS io{};
            if (GetProcessIoCounters(monitor, &io)) {
                double bytes = io.WriteTransferCount;
                rate = S::number(bytes * 1000 / 1048576 / lastPoll, 'f', 1) + " MB/s";
                double total = QFileInfo(args.last()).size() * plan.ratio;
                if (args.last().endsWith('\\') && args.size() > 1)
                    total = QFileInfo(args[args.size() - 2]).size() * plan.ratio;
                int pct = reported < 0 ? (total > 0 ? qBound(0, int(100 * bytes / total), 98) : 0) : reported;
                if (total > bytes && bytes > 0 && reported < 0)
                    rate +=
                        S("    预计 %1 秒").arg(int(qMin(86400., (total - bytes) / bytes * lastPoll / 1000)));
                tick(reported < 0 ? "解压中 · 估算进度" : "正在解压 · " + basename(exe), pct, rate);
            }
        }
        B data = proc.readAll();
        if (data.isEmpty())
            continue;
        tail = (tail + data).right(32768);
        if (enc) {
            partial += data;
            while (partial.contains('\n')) {
                auto line = partial.first(partial.indexOf('\n')).trimmed().split(' ');
                partial.remove(0, partial.indexOf('\n') + 1);
                if (line.size() == 4 && line[0] == "DATA")
                    progress("ENC 解密与完整性校验", line[1].toLongLong(), line[2].toLongLong(), time);
            }
        } else {
            S text = S::fromUtf8(tail);
            if (!confirmed) {
                auto match = off.match(text);
                if (match.hasMatch())
                    confirmed = match.captured(1).toLongLong() == expected;
            }
            auto it = percent.globalMatch(S::fromUtf8(data));
            int pct = -1;
            while (it.hasNext())
                pct = it.next().captured(1).toInt();
            if (pct >= 0) {
                reported = pct;
                tick("正在解压 · " + basename(exe), pct, rate);
            }
        }
    } while (proc.state() != QProcess::NotRunning);
    if (!confirmed)
        return -12;
    if (proc.exitStatus() == QProcess::CrashExit)
        return -13;
    int rc = proc.exitCode();
    if (!enc && rc) {
        static const QRegularExpression bad(
            R"(wrong (archive )?password|incorrect password|password (is needed|required)|invalid password|bad password|encrypted file|encrypted archive|0xa00000(20|21|60)|密码错误|密码不对|密码不正确)",
            QRegularExpression::CaseInsensitiveOption);
        if (S::fromUtf8(tail).contains(bad) || S::fromLocal8Bit(tail).contains(bad) || rc == 11)
            return -11;
    }
    return rc;
}
inline DWORD Task::tryMove(S from, S to) {
    S src = longPath(from), dst = longPath(to);
    static constexpr int delays[] = {15, 30, 60, 100, 150, 200, 250, 300, 350, 400};
    for (int attempt = 0;; ++attempt) {
        check();
        if (MoveFileExW(wide(src), wide(dst), 0))
            return ERROR_SUCCESS;
        DWORD err = GetLastError();
        if (err == ERROR_NOT_SAME_DEVICE || err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS ||
            existsWin(to))
            return err;
        if ((err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION && err != ERROR_LOCK_VIOLATION) ||
            attempt >= int(std::size(delays)))
            return err;
        QThread::msleep(delays[attempt]);
    }
}
inline void Task::copy(S src, S dst, qint64 offset) {
    QFile in(src), out(dst);
    if (!in.open(QIODevice::ReadOnly) || !in.seek(offset) ||
        !out.open(QIODevice::WriteOnly | QIODevice::NewOnly))
        throw S("无法读写临时文件 ") + out.errorString();
    QElapsedTimer t;
    t.start();
    qint64 total = in.size() - offset;
    while (in.pos() < offset + total) {
        check();
        B b = in.read(4 * 1024 * 1024);
        if (b.isEmpty() || out.write(b) != b.size())
            throw S("复制失败，请检查剩余空间和权限");
        progress(offset ? "切出内嵌压缩数据" : "复制文件", out.pos(), total, t);
    }
    if (!out.flush())
        throw S("写入失败");
}
inline Paths Task::files(S dir) {
    if (reparse(dir))
        fail("ERR_UNSAFE_PATH", "无效的输出目录或重解析点");
    Paths list;
    QDirIterator it(dir, QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        check();
        auto p = it.next();
        if (reparse(p)) {
            note(S("重解析检查失败 · 系统码 %1 · 路径长度 %2").arg(GetLastError()).arg(p.size()));
            fail("ERR_UNSAFE_PATH", "发现链接或重解析点，已阻止发布");
        }
        if (it.fileInfo().isFile())
            list << p;
    }
    return list;
}
inline void Task::unpack(S file, S folder, S fmt, S pw, qint64 offset) {
    QTemporaryDir staging(QFileInfo(folder).absolutePath() + "/.working-XXXXXX");
    if (!staging.isValid())
        throw S("暂存目录创建失败");
    S tmp = staging.path(), dest = tmp + "/out";
    auto ready = [&] {
        if (files(dest).isEmpty())
            return false;
        if (tryMove(dest, folder) != ERROR_SUCCESS)
            throw S("暂存目录无法转为正式输出");
        return true;
    };
    if (fmt == "enc" || fmt == "pea") {
        if (fmt == "pea" && !plan.tools.contains("pea"))
            fail("ERR_PEA_MISSING", "请先安装 PeaZip");
        if (pw.isEmpty())
            throw S("PASSWORD");
        tick("正在验证 " + fmt.toUpper() + " 密码", 0);
        if (fmt == "enc") {
            S zip = tmp + "/payload.zip";
            RamZip ram(QFileInfo(file).size());
            int rc = 8;
            if (ram.ready()) {
                note("ENC · 内存暂存");
                tick("ENC · 内存暂存", 0);
                rc = run(appDir() + "/SseDecrypt.exe", {pathWin(file), ram.name}, tmp, pw);
            }
            if (rc == 8) {
                ram.release();
                note("ENC · 磁盘暂存");
                rc = run(appDir() + "/SseDecrypt.exe", {pathWin(file), pathWin(zip)}, tmp, pw);
            }
            if (rc == 3)
                throw S("PASSWORD");
            if (rc == 4)
                fail("ERR_UNSUPPORTED_FORMAT", "ENC 文件头或算法不支持");
            if (rc == 6)
                fail("ERR_DECRYPTION_FAILED", "ENC 完整性校验未通过");
            if (rc == -10)
                fail("ERR_PROCESS_START_FAILED", "无法启动 SseDecrypt.exe，请检查权限和组件");
            if (rc)
                fail("ERR_DECRYPTION_FAILED", "ENC 解密失败，退出码 " + S::number(rc));
            if (!QDir().mkdir(dest))
                throw S("解密暂存失败");
            if (ram.ready()) {
                B data = ram.data();
                QBuffer verified(&data);
                verified.open(QIODevice::ReadOnly);
                expandZip(verified, dest);
            } else {
                QFile verified(zip);
                if (!verified.open(QIODevice::ReadOnly))
                    throw S("无法读取已验证的 ZIP");
                expandZip(verified, dest);
            }
        } else {
            if (suffix(file) != "pea") {
                copy(file, tmp + "/input.pea");
                file = tmp + "/input.pea";
            }
            int rc = run(plan.tools["pea"],
                         {"UNPEA", pathWin(file), pathWin(dest), "RESETDATE", "RESETATTR", "EXTRACT2DIR",
                          "INTERACTIVE"},
                         tmp, pw, -1, true);
            if (rc == -11)
                throw S("PASSWORD");
            if (rc)
                throw S("Pea 解压失败，退出码 ") + S::number(rc);
        }
        if (!ready())
            throw S("解密后没有可用文件");
        return;
    }
    Paths order{"7zip", "bandizip", "unrar", "winrar"};
    if (order.removeOne(plan.pref))
        order.prepend(plan.pref);
    bool attempted = false, wrong = false, started = false;
    int last = 0;
    auto attempt = [&](S key, S input, bool direct) {
        check();
        S exe = plan.tools.value(key);
        if (exe.isEmpty())
            return false;
        attempted = true;
        dest = tmp + "/" + id();
        if (!QDir().mkdir(dest))
            throw S("无法建立引擎暂存目录");
        Paths args{"x", "-y"};
        S out = pathWin(dest);
        if (key == "7zip") {
            args << "-bsp1" << "-sccUTF-8" << "-o" + out;
            if (direct)
                args << "-tzip";
            args << "-p" + pw << "--" << pathWin(input);
        } else if (key == "bandizip") {
            args << "-o:" + out << "-p:" + pw << pathWin(input);
        } else {
            if (key == "winrar")
                args << "-ibck" << "-inul";
            args << "-o+" << "-p" + (pw.isEmpty() ? "-" : pw) << "--" << pathWin(input) << out + "\\";
        }
        note("引擎 · " + basename(exe));
        tick("正在解压 · " + basename(exe), 0);
        last = run(exe, args, tmp, {}, direct ? offset : -1);
        if (last != -10)
            started = true;
        if (last == -11)
            wrong = true;
        if (last)
            note("引擎返回 " + S::number(last));
        return last == 0 && ready();
    };
    if (offset > 0) {
        note("内嵌数据偏移 " + S::number(offset));
        if (fmt == "zip" && order.first() == "7zip" && attempt("7zip", file, true))
            return;
        if (wrong)
            throw S("PASSWORD");
        copy(file, tmp + "/archive." + fmt, offset);
        file = tmp + "/archive." + fmt;
    }
    Paths kinds = fmt.isEmpty() ? Paths{"zip", "rar", "7z"} : Paths{fmt};
    for (S type : kinds) {
        S input = file;
        if (!volume(file) && suffix(file) != type && !(suffix(file) == "rar" && type == "rar")) {
            input = tmp + "/input." + type;
            copy(file, input);
        }
        for (S key : order) {
            if (key == "unrar" && type != "rar")
                continue;
            if (attempt(key, input, false))
                return;
            if (wrong)
                throw S("PASSWORD");
        }
    }
    if (!attempted)
        fail("ERR_ENGINE_NOT_FOUND", "请安装 7-Zip、Bandizip 或 WinRAR");
    if (!started)
        fail("ERR_PROCESS_START_FAILED", "引擎启动失败，请检查权限或切换引擎");
    fail("ERR_EXTRACT_FAILED", "无法解压，请检查格式、分卷和可用空间");
}
