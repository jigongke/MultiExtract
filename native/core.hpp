#pragma once
#define NOMINMAX
#include <QtCore>
#include <QtWidgets>
#include <QtNetwork>
#include <QtConcurrent>
#include <QtSql>
#include <windows.h>
#include <wincrypt.h>
#include <zlib.h>
#include <atomic>
#include <memory>

using S = QString;
using J = QJsonObject;
using A = QJsonArray;
using B = QByteArray;
using Paths = QStringList;
inline S appDir() {
    return QApplication::applicationDirPath();
}
inline S entryExe() {
    S p = QDir::fromNativeSeparators(qEnvironmentVariable("MULTIEXTRACT_PREVIEW_LAUNCHER"));
    if (QFileInfo(p).isAbsolute() && QFileInfo(p).isFile() && p.endsWith(".exe", Qt::CaseInsensitive))
        return p;
    return QCoreApplication::applicationFilePath();
}
inline S id() {
    return QUuid::createUuid().toString(QUuid::WithoutBraces);
}
inline S baseDir() {
    return QDir::fromNativeSeparators(qEnvironmentVariable("APPDATA")) + "/MultiExtractNative";
}
inline S norm(S p) {
    return QDir::cleanPath(QDir::fromNativeSeparators(p));
}
inline S basename(S p) {
    return QFileInfo(p).fileName();
}
inline S suffix(S p) {
    return QFileInfo(p).suffix().toLower();
}
inline S pathWin(S p) {
    return QDir::toNativeSeparators(p);
}
inline LPCWSTR wide(const S &s) {
    return reinterpret_cast<LPCWSTR>(s.utf16());
}
inline B json(J j) {
    return QJsonDocument(j).toJson(QJsonDocument::Compact);
}
inline J readJson(S p) {
    QFile f(p);
    return f.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(f.readAll()).object() : J{};
}
inline bool save(S p, B data) {
    QSaveFile f(p);
    return f.open(QIODevice::WriteOnly) && f.write(data) == data.size() && f.commit();
}
inline S uuidFolder(S root, S stem) {
    if (!QDir().mkpath(root))
        throw S("无法创建输出目录 ") + root;
    S dir = root + "/" + stem + "_" + id().left(10);
    if (!QDir().mkdir(dir))
        throw S("无法创建任务目录 ") + dir;
    return dir;
}
inline S longPath(S p) {
    S native = pathWin(QFileInfo(p).absoluteFilePath());
    if (native.startsWith("\\\\?\\"))
        return native;
    return native.startsWith("\\\\") ? "\\\\?\\UNC\\" + native.mid(2) : "\\\\?\\" + native;
}
inline bool existsWin(S p) {
    return GetFileAttributesW(wide(longPath(p))) != INVALID_FILE_ATTRIBUTES;
}
inline bool reparse(S p) {
    DWORD flags = GetFileAttributesW(wide(longPath(p)));
    return flags == INVALID_FILE_ATTRIBUTES || (flags & FILE_ATTRIBUTE_REPARSE_POINT);
}
inline bool removeFileWin(S p) {
    S lp = longPath(p);
    DWORD flags = GetFileAttributesW(wide(lp));
    if (flags == INVALID_FILE_ATTRIBUTES || (flags & FILE_ATTRIBUTE_REPARSE_POINT))
        return false;
    if (flags & FILE_ATTRIBUTE_READONLY)
        SetFileAttributesW(wide(lp), flags & ~FILE_ATTRIBUTE_READONLY);
    return DeleteFileW(wide(lp));
}
inline bool removeTreeWin(S dir) {
    if (reparse(dir))
        return false;
    QDirIterator it(dir, QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        S p = it.next(), lp = longPath(p);
        DWORD flags = GetFileAttributesW(wide(lp));
        if (flags != INVALID_FILE_ATTRIBUTES && !(flags & FILE_ATTRIBUTE_REPARSE_POINT) &&
            (flags & FILE_ATTRIBUTE_READONLY))
            SetFileAttributesW(wide(lp), flags & ~FILE_ATTRIBUTE_READONLY);
    }
    S lp = longPath(dir);
    DWORD flags = GetFileAttributesW(wide(lp));
    if (flags != INVALID_FILE_ATTRIBUTES && (flags & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(wide(lp), flags & ~FILE_ATTRIBUTE_READONLY);
    return QDir(dir).removeRecursively();
}
inline B protect(B b, bool enc) {
    DATA_BLOB in{DWORD(b.size()), (BYTE *)b.data()}, out{};
    bool ok =
        enc ? CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)
            : CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out);
    if (!ok)
        return {};
    B result((char *)out.pbData, out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return result;
}
struct Vault {
    J entries, presets, defaults;
    Paths order;
    bool valid = true;
    S path = baseDir() + "/password_vault.json";
    void load() {
        if (!QFile::exists(path))
            return;
        S str = readJson(path)["vault"].toString();
        B data = protect(B::fromBase64(str.mid(6).toLatin1()), false);
        if (data.size() < 4 || data.size() % 2) {
            valid = false;
            return;
        }
        J doc = QJsonDocument::fromJson(S::fromUtf16((char16_t *)data.data(), data.size() / 2 - 1).toUtf8())
                    .object();
        if (!doc["entries"].isObject() || !doc["presets"].isObject()) {
            valid = false;
            return;
        }
        entries = doc["entries"].toObject();
        presets = doc["presets"].toObject();
        defaults = doc["legacy_defaults"].toObject();
        for (auto e : doc["order"].toArray())
            if (entries.contains(e.toString()))
                order << e.toString();
        // Legacy vault entry order in JSON represents oldest to newest.
        QHash<S, int> offsets;
        S raw = S::fromUtf16(reinterpret_cast<const char16_t *>(data.constData()), data.size() / 2 - 1);
        auto legacy = entries.keys();
        for (auto key : legacy)
            offsets[key] = raw.indexOf("\"" + key + "\"");
        std::sort(legacy.begin(), legacy.end(),
                  [&](auto a, auto b) { return offsets.value(a) > offsets.value(b); });
        for (auto key : legacy)
            if (!order.contains(key))
                order << key;
    }
    Paths choices() const {
        Paths list;
        for (auto key : order)
            list << entries.value(key).toString();
        return list;
    }
    S add(S pw) {
        if (pw.isEmpty())
            return {};
        S key;
        for (auto it = entries.begin(); it != entries.end(); ++it)
            if (it.value().toString() == pw) {
                key = it.key();
                break;
            }
        if (key.isEmpty())
            key = id();
        entries[key] = pw;
        order.removeAll(key);
        order.prepend(key);
        return key;
    }
    bool persist() {
        if (!valid)
            return false;
        S plain = S::fromUtf8(json({{"entries", entries},
                                    {"presets", presets},
                                    {"legacy_defaults", defaults},
                                    {"order", A::fromStringList(order)}}));
        B enc = protect(B((char *)plain.utf16(), (plain.size() + 1) * 2), true);
        return !enc.isEmpty() && save(path, json({{"vault", "dpapi:" + S::fromLatin1(enc.toBase64())}}));
    }
    void clear() {
        order.clear();
        entries = {};
        defaults = {};
        for (auto key : presets.keys()) {
            A arr = presets[key].toArray();
            for (int i = 0; i < arr.size(); i++) {
                A r = arr[i].toArray();
                if (!r.isEmpty()) {
                    r[0] = QJsonValue::Null;
                    arr[i] = r;
                }
            }
            presets[key] = arr;
        }
    }
};
inline bool continuation(S p) {
    static QRegularExpression re(R"(\.(?:7z|zip)\.(\d{3})$|\.part(\d+)\.rar$|\.[rz]\d\d$)",
                                 QRegularExpression::CaseInsensitiveOption);
    auto m = re.match(p);
    return m.hasMatch() && m.captured(1).toInt() != 1 && m.captured(2).toInt() != 1;
}
inline bool volume(S p) {
    static QRegularExpression re(R"(\.(7z|zip)\.001$|\.part0*1\.rar$)",
                                 QRegularExpression::CaseInsensitiveOption);
    return re.match(p).hasMatch();
}
inline bool terminal(S p) {
    static auto exts = S("doc docx docm dotx dotm xls xlsx xlsm xlsb xltx xltm xlam ppt pptx pptm ppsx ppsm "
                         "potx potm odt ods odp odg epub pdf jar apk exe dll")
                           .split(' ');
    return exts.contains(suffix(p));
}
inline S magic(B h) {
    if (h.startsWith("SSEFE"))
        return "enc";
    if (h.startsWith(B::fromHex("ea01")) || h.startsWith(B::fromHex("ea02")))
        if (h.mid(10, 6) == B::fromHex("0000504f4400"))
            return "pea";
    if (h.startsWith("PK\007\010") || h.startsWith("PK\003\004") || h.startsWith("PK\005\006"))
        return "zip";
    if (h.startsWith("Rar!\x1a\007"))
        return "rar";
    if (h.startsWith(B::fromHex("377abcaf271c")))
        return "7z";
    return {};
}
inline B at(QIODevice &f, qint64 pos, int n) {
    return pos >= 0 && f.seek(pos) ? f.read(n) : B();
}
inline quint16 u16(const B &b, int i) {
    return qFromLittleEndian<quint16>(b.constData() + i);
}
inline quint32 u32(const B &b, int i) {
    return qFromLittleEndian<quint32>(b.constData() + i);
}
inline quint64 u64(const B &b, int i) {
    return qFromLittleEndian<quint64>(b.constData() + i);
}
struct Directory {
    qint64 start = -1, offset = -1, count = 0, end = -1;
};
inline Directory central(QIODevice &f) {
    qint64 base = qMax<qint64>(0, f.size() - 65557);
    B tail = at(f, base, 65557);
    int n = tail.lastIndexOf("PK\005\006");
    if (n < 0 || n + 22 > tail.size())
        return {};
    qint64 end = base + n, count = u16(tail, n + 10), size = u32(tail, n + 12), pos = u32(tail, n + 16);
    B loc = at(f, end - 20, 20);
    if (loc.startsWith("PK\006\007")) {
        B z = at(f, end - 76, 56);
        if (z.size() != 56 || !z.startsWith("PK\006\006"))
            return {};
        end -= 76;
        count = u64(z, 32);
        size = u64(z, 40);
        pos = u64(z, 48);
    }
    if (size < 46 || size > end || pos < 0 || count <= 0 || count > 1000000)
        return {};
    qint64 start = end - size;
    if (at(f, start, 4) != "PK\001\002")
        return {};
    return {start, start - pos, count, end};
}
inline S findKind(S p) {
    QFile f(p);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return magic(f.read(32));
}
inline qint64 embedded(S p) {
    QFile f(p);
    if (!f.open(QIODevice::ReadOnly))
        return -1;
    auto dir = central(f);
    if (dir.offset > 0 && at(f, dir.offset, 4) == "PK\003\004")
        return dir.offset;
    return -1;
}
inline S engineKey(S file) {
    auto name = QFileInfo(file).baseName().toLower();
    if (name.startsWith("7z"))
        return "7zip";
    if (name.startsWith("bz") || name.startsWith("bandizip"))
        return "bandizip";
    if (name == "unrar" || name == "rar")
        return "unrar";
    if (name == "winrar")
        return "winrar";
    if (name == "pea")
        return "pea";
    return {};
}
inline QMap<S, S> discover(S custom = {}) {
    QMap<S, S> found;
    Paths roots = {appDir(),
                   QFileInfo(entryExe()).absolutePath(),
                   qEnvironmentVariable("ProgramW6432"),
                   qEnvironmentVariable("ProgramFiles"),
                   qEnvironmentVariable("ProgramFiles(x86)"),
                   qEnvironmentVariable("LOCALAPPDATA") + "/Programs"};
    for (S rel : Paths{"7-Zip/7z.exe", "7-Zip/7za.exe", "Bandizip/bz.exe", "WinRAR/UnRAR.exe",
                       "WinRAR/WinRAR.exe", "Bandizip/Bandizip.exe", "PeaZip/pea.exe"}) {
        S key = engineKey(rel), name = basename(rel);
        Paths candidates;
        for (auto root : roots)
            if (!root.isEmpty())
                candidates << root + "/" + rel << root + "/" + name;
        if (key == "pea" && !qEnvironmentVariableIsEmpty("MULTIEXTRACT_PEA"))
            candidates.prepend(qEnvironmentVariable("MULTIEXTRACT_PEA"));
        for (S hive : Paths{"HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"}) {
            S path = hive + "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\";
            S v = QSettings(path + name, QSettings::NativeFormat).value(".").toString();
            if (!v.isEmpty())
                candidates << v;
            for (S k : Paths{"7-Zip", "WinRAR", "Bandizip"}) {
                QSettings reg(hive + "\\SOFTWARE\\" + k, QSettings::NativeFormat);
                for (S a : Paths{"Path", "Path64", "InstallPath"}) {
                    S entry = reg.value(a).toString();
                    if (!entry.isEmpty())
                        candidates << entry + "/" + name;
                }
            }
        }
        candidates << QStandardPaths::findExecutable(name);
        for (auto f : candidates)
            if (!found.contains(key) && QFileInfo(f).isFile())
                found[key] = QFileInfo(f).absoluteFilePath();
    }
    if (QFileInfo(custom).isFile() && !engineKey(custom).isEmpty())
        found[engineKey(custom)] = custom;
    return found;
}
struct Plan {
    S source, root, target, pref;
    QMap<S, S> tools;
    Paths passwords, formats, history;
    double ratio = 3;
    bool keep = true, organize = true, group = false, jpg = false, verify = false, open = false;
};
struct Task {
    Plan plan;
    std::atomic_bool stop{false};
    std::mutex mutex;
    S status = "等待中", speed, detail, log, output, code;
    Paths learned;
    int layer = 0, percent = 0, done = 0, verified = 0;
    int logVersion = 0, logGeneration = 0;
    std::atomic_bool needsPaint{true};
    double learnedRatio = 0;
    bool finished = false, failed = false, cancelled = false;
    void check() {
        if (stop)
            throw S("已取消");
    }
    void note(S s) {
        std::lock_guard lock(mutex);
        ++logVersion;
        needsPaint = true;
        log += s + "\n";
        if (log.size() > 300000) {
            log.remove(0, log.indexOf('\n', 8000) + 1);
            ++logGeneration;
        }
    }
    void tick(S s, int pct, S rate = {}) {
        std::lock_guard lock(mutex);
        pct = qBound(0, pct, 100);
        if (status == s && percent == pct && speed == rate)
            return;
        needsPaint = true;
        status = s;
        percent = pct;
        speed = rate;
    }
    void fail(S c, S message) {
        code = c;
        throw message;
    }
    void progress(S label, qint64 doneBytes, qint64 total, QElapsedTimer &t) {
        tick(label, int(100. * doneBytes / qMax<qint64>(total, 1)),
             S::number(doneBytes * 1000. / 1048576 / qMax<qint64>(1, t.elapsed()), 'f', 1) + " MB/s");
    }
    void expandZip(QIODevice &f, S dest);
    int run(S exe, Paths args, S cwd, S secret = {}, qint64 expected = -1, bool pea = false);
    void unpack(S file, S folder, S fmt, S pw, qint64 offset);
    void work();
    void execute();
    DWORD tryMove(S from, S to);
    void copy(S src, S dst, qint64 offset = 0);
    Paths files(S dir);
    S next(Paths list);
    B hash(S file, B &buffer);
};
using Job = std::shared_ptr<Task>;
