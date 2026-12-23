#pragma once
#include "engines.hpp"
#include <bcrypt.h>
#include <emmintrin.h>
#include <bit>

// Windows x64 guarantees SSE2. Filter 16 possible offsets by the first two bytes,
// then check all six signature bytes. The final partial vector is handled below.
inline qsizetype signatureOffset(QByteArrayView bytes, const B &signature) {
    const auto *p = bytes.data();
    const auto *key = signature.constData();
    const qsizetype len = signature.size(), end = bytes.size() - len + 1;
    Q_ASSERT(len == 6);
    const auto first = _mm_set1_epi8(key[0]), second = _mm_set1_epi8(key[1]);
    qsizetype i = 0;
    for (; i + 16 <= end; i += 16) {
        auto a = _mm_loadu_si128(reinterpret_cast<const __m128i *>(p + i));
        auto b = _mm_loadu_si128(reinterpret_cast<const __m128i *>(p + i + 1));
        unsigned mask = _mm_movemask_epi8(_mm_and_si128(_mm_cmpeq_epi8(a, first), _mm_cmpeq_epi8(b, second)));
        while (mask) {
            auto offset = i + std::countr_zero(mask);
            if (!memcmp(p + offset, key, len))
                return offset;
            mask &= mask - 1;
        }
    }
    for (; i < end; ++i)
        if (!memcmp(p + i, key, len))
            return i;
    return -1;
}
struct Hit {
    S kind;
    qint64 offset = 0;
};
inline Hit probe(S file, Task &task, bool deep) {
    QFile f(file);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    S kind = magic(f.read(32));
    if (!kind.isEmpty())
        return {kind};
    if (volume(file))
        return {suffix(file) == "rar" ? "rar" : file.section('.', -2, -2).toLower()};
    qint64 offset = embedded(file);
    if (offset > 0)
        return {"zip", offset};
    if (!deep)
        return {};
    f.seek(0);
    static const B markers[] = {B::fromHex("377abcaf271c"), B::fromHex("526172211a07")};
    constexpr int block = 4 * 1024 * 1024;
    B chunk(block + 5, Qt::Uninitialized);
    qsizetype carry = 0;
    QElapsedTimer t;
    t.start();
    qint64 limit = qMin<qint64>(f.size(), 1LL << 30);
    while (f.pos() < limit) {
        task.check();
        qint64 start = f.pos() - carry;
        auto n = f.read(chunk.data() + carry, block);
        if (n <= 0)
            break;
        const auto size = n + carry;
        for (const auto &marker : markers) {
            auto i = signatureOffset(QByteArrayView(chunk.constData(), size), marker);
            if (i >= 0)
                return {magic(marker), start + i};
        }
        carry = qMin<qsizetype>(size, 5);
        memmove(chunk.data(), chunk.constData() + size - carry, carry);
        task.progress("深度扫描", f.pos(), limit, t);
    }
    return {};
}
inline S Task::next(Paths list) {
    QList<QPair<qint64, S>> big;
    S disguised;
    for (auto file : list) {
        check();
        if (terminal(file) || continuation(file))
            continue;
        S k = findKind(file);
        if (volume(file) || (!k.isEmpty() && Paths{"enc", "pea", "zip", "rar", "7z"}.contains(suffix(file))))
            return file;
        if (!k.isEmpty() && disguised.isEmpty())
            disguised = file;
        if (QFileInfo(file).size() >= 1048576)
            big.append({QFileInfo(file).size(), file});
    }
    if (!disguised.isEmpty())
        return disguised;
    for (auto file : list) {
        check();
        if (!terminal(file) && !continuation(file) && embedded(file) > 0)
            return file;
    }
    std::sort(big.rbegin(), big.rend());
    for (int i = 0; i < qMin<int>(3, big.size()); i++)
        if (!probe(big[i].second, *this, true).kind.isEmpty())
            return big[i].second;
    return {};
}
inline B Task::hash(S path, B &buffer) {
    check();
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        throw S("校验时读取失败");
    // Use the Windows SHA-256 provider, with Qt as a fallback if unavailable.
    BCRYPT_ALG_HANDLE provider = nullptr;
    BCRYPT_HASH_HANDLE ctx = nullptr;
    auto cleanup = qScopeGuard([&] {
        if (ctx)
            BCryptDestroyHash(ctx);
        if (provider)
            BCryptCloseAlgorithmProvider(provider, 0);
    });
    bool native = BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
                  BCryptCreateHash(provider, &ctx, nullptr, 0, nullptr, 0, 0) >= 0;
    QCryptographicHash h(QCryptographicHash::Sha256);
    while (!f.atEnd()) {
        check();
        const auto n = f.read(buffer.data(), buffer.size());
        if (n <= 0)
            throw S("校验中断");
        if (!native)
            h.addData(QByteArrayView(buffer.constData(), n));
        else if (BCryptHashData(ctx, reinterpret_cast<PUCHAR>(buffer.data()), ULONG(n), 0) < 0)
            fail("ERR_OUTPUT_VERIFY_FAILED", "SHA-256 计算中断");
    }
    if (!native)
        return h.result();
    B digest(32, Qt::Uninitialized);
    if (BCryptFinishHash(ctx, reinterpret_cast<PUCHAR>(digest.data()), 32, 0) < 0)
        fail("ERR_OUTPUT_VERIFY_FAILED", "无法完成 SHA-256 校验");
    return digest;
}
inline void Task::execute() {
    const auto &p = plan;
    QFileInfo info(p.source);
    if (!info.isFile() || continuation(p.source))
        fail("ERR_FILE_NOT_FOUND", "请选择可读取的文件或首个分卷");
    if (p.root.isEmpty() || !QDir::isAbsolutePath(p.root) ||
        (!p.target.isEmpty() && !QDir::isAbsolutePath(p.target)))
        throw S("输出位置必须为绝对路径");
    S stem = info.completeBaseName().left(90) + "_解压";
    S root = uuidFolder(p.root, stem);
    output = root;
    note("破壳解压 · C++ 4.0.1\n任务 " + info.fileName() + "\n工作目录 " + root);
    Paths layers, produced;
    S file = p.source;
    for (int i = 0; i < p.formats.size(); i++) {
        check();
        {
            std::lock_guard lock(mutex);
            layer = i + 1;
            needsPaint = true;
        }
        tick("识别格式", 0);
        auto hit = probe(file, *this, p.formats[i].isEmpty());
        S fmt = hit.kind;
        if (fmt != "enc" && fmt != "pea" && !p.formats[i].isEmpty()) {
            fmt = p.formats[i];
            if (fmt != hit.kind)
                hit.offset = 0;
        }
        if (hit.kind.isEmpty() && Paths{"enc", "pea"}.contains(suffix(file)))
            fail("ERR_FILE_FORMAT_UNKNOWN", "加密文件头无效");
        S dest = root + "/第" + S::number(i + 1) + "层";
        note(S("第 %1 层 · %2 · %3").arg(i + 1).arg(basename(file), fmt.isEmpty() ? "自动" : fmt));
        Paths attempts{p.passwords.value(i)};
        attempts += learned;
        attempts += p.history;
        attempts.removeDuplicates();
        for (int j = 0; j < attempts.size(); j++) {
            check();
            try {
                if (j)
                    note("按顺序重试密码库候选 " + S::number(j));
                unpack(file, dest, fmt, attempts[j], hit.offset);
                if (!attempts[j].isEmpty())
                    learned.prepend(attempts[j]);
                break;
            } catch (const S &msg) {
                if (msg != "PASSWORD")
                    throw;
                if (j == attempts.size() - 1)
                    fail("ERR_PASSWORD_WRONG", "密码未通过，或加密数据已损坏");
            }
        }
        layers << dest;
        done = i + 1;
        produced = files(dest);
        if (fmt != "enc" && fmt != "pea" && QFileInfo(file).size() > 0) {
            qint64 bytes = 0;
            for (const auto &f : produced)
                bytes += QFileInfo(f).size();
            learnedRatio = qBound(.2, double(bytes) / QFileInfo(file).size(), 50.);
            plan.ratio = learnedRatio;
        }
        note(S("第 %1 层完成，共 %2 个文件").arg(done).arg(produced.size()));
        if (i + 1 < p.formats.size()) {
            tick("查找下一层", 100);
            file = next(produced);
            if (file.isEmpty()) {
                note("已到最终文件，停止继续解压");
                break;
            }
        }
    }
    check();
    if (layers.isEmpty())
        throw S("请设置解压层数");
    S finalDir = layers.last();
    QMap<S, B> hashes;
    B hashBuffer(p.verify ? 4194304 : 0, Qt::Uninitialized);
    int index = 0;
    if (p.verify)
        for (auto f : produced) {
            tick("读取校验基准", 100 * index++ / produced.size());
            hashes[QDir(finalDir).relativeFilePath(f)] = hash(f, hashBuffer);
        }
    QMap<S, S> moved;
    Paths copied;
    if (p.organize) {
        S target = p.target.isEmpty() ? root : p.target;
        if (target.startsWith(root + "/", Qt::CaseInsensitive))
            throw S("最终位置无效");
        if (!QDir().mkpath(target))
            throw S("创建最终目录失败");
        if (p.group && !p.target.isEmpty())
            target = uuidFolder(target, stem);
        auto items = QDir(finalDir).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System |
                                                  QDir::NoDotAndDotDot);
        bool dirs = std::any_of(items.begin(), items.end(), [](const auto &f) { return f.isDir(); });
        for (const auto &item : items) {
            check();
            S name = item.fileName(), src = item.absoluteFilePath();
            if (reparse(src))
                throw S("拒绝移动链接");
            if (p.jpg && item.isFile() && Paths{"jpg", "jpeg"}.contains(suffix(src))) {
                if (!removeFileWin(src))
                    throw S("无法清理顶层 JPG");
                hashes.remove(name);
                note("已按设置移除顶层图片 " + name);
                continue;
            }
            if (p.target.isEmpty() && !dirs)
                continue;
            tick("整理最终输出", 0);
            S dst;
            // MoveFileExW(..., 0) never replaces an existing target and returns
            // ERROR_NOT_SAME_DEVICE for both files and directories across volumes.
            auto publish = [&](S from) {
                dst = target + "/" + name;
                for (int i = 1;; ++i) {
                    DWORD err = tryMove(from, dst);
                    if (err == ERROR_SUCCESS)
                        return true;
                    if (err == ERROR_NOT_SAME_DEVICE)
                        return false;
                    if (err != ERROR_ALREADY_EXISTS && err != ERROR_FILE_EXISTS && !existsWin(dst))
                        throw S("移动失败，系统错误 ") + S::number(err);
                    if (i > 10000)
                        throw S("同名目标过多");
                    dst = target + "/" + S::number(i) + "_" + name;
                }
            };
            if (!publish(src)) {
                QTemporaryDir tmp(target + "/.copy-XXXXXX");
                if (!tmp.isValid())
                    throw S("无法创建复制目录");
                S temp = tmp.path() + "/" + name;
                if (item.isFile())
                    copy(src, temp);
                else {
                    if (!QDir().mkpath(temp))
                        throw S("复制目录失败");
                    QDirIterator it(src,
                                    QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                                    QDirIterator::Subdirectories);
                    while (it.hasNext()) {
                        check();
                        S old = it.next(), to = temp + "/" + QDir(src).relativeFilePath(old);
                        if (reparse(old))
                            throw S("复制时发现链接");
                        if (it.fileInfo().isDir()) {
                            if (!QDir().mkpath(to))
                                throw S("复制目录失败");
                        } else {
                            if (!QDir().mkpath(QFileInfo(to).absolutePath()))
                                throw S("复制目录失败");
                            copy(old, to);
                        }
                    }
                }
                if (!publish(temp))
                    throw S("发布复制结果失败");
                copied << name; // Retain originals until post-copy hashes pass.
            }
            moved[name] = dst;
            note("已输出 " + dst);
            output = target;
        }
    }
    if (p.verify) {
        for (auto it = hashes.begin(); it != hashes.end(); ++it) {
            S first = it.key().section('/', 0, 0);
            S path = moved.value(first, finalDir + "/" + first) + it.key().mid(first.size());
            tick("SHA-256 校验", 100 * verified / hashes.size());
            if (hash(path, hashBuffer) != it.value())
                fail("ERR_OUTPUT_VERIFY_FAILED", "最终文件校验不一致");
            ++verified;
        }
        note(S("SHA-256 校验通过，共 %1 个文件").arg(verified));
    }
    check();
    for (auto key : copied) {
        S old = finalDir + "/" + key;
        if (existsWin(old) && !reparse(old)) {
            if (!(QFileInfo(old).isDir() ? removeTreeWin(old) : removeFileWin(old)))
                note("未能清理复制源 " + old);
        }
    }
    QDir().rmdir(finalDir);
    if (p.keep)
        for (auto old : layers)
            if (old != finalDir && !reparse(old) && !removeTreeWin(old))
                note("未能清理 " + old);
    if (output != root)
        QDir().rmdir(root);
    if (!QFileInfo::exists(output))
        output = p.root;
}
inline void Task::work() {
    try {
        execute();
        tick("已完成", 100);
    } catch (const S &msg) {
        cancelled = stop.load();
        failed = !cancelled;
        if (code.isEmpty())
            code = cancelled ? "ERR_CANCELLED" : "ERR_EXTRACT_FAILED";
        detail = msg;
        note("[" + code + "] " + msg);
        if (!output.isEmpty())
            note("已保留现有产物 " + output);
        tick(cancelled ? "已取消" : "解压失败", 0);
    } catch (...) {
        failed = true;
        detail = "意外异常";
        tick("解压失败", 0);
    }
    note(S("完成 %1/%2 层").arg(done).arg(plan.formats.size()));
    std::lock_guard lock(mutex);
    finished = true;
}
