#pragma once
#include "core.hpp"

// Stable libzstd streaming ABI. Use the same bounded buffers as DEFLATE.
extern "C" {
struct ZSTD_DCtx_s;
struct NativeInput {
    const void *src;
    size_t size, pos;
};
struct NativeOutput {
    void *dst;
    size_t size, pos;
};
ZSTD_DCtx_s *ZSTD_createDStream();
size_t ZSTD_initDStream(ZSTD_DCtx_s *);
size_t ZSTD_freeDStream(ZSTD_DCtx_s *);
size_t ZSTD_decompressStream(ZSTD_DCtx_s *, NativeOutput *, NativeInput *);
unsigned ZSTD_isError(size_t);
}
// SSE validates the MAC before this routine sees the temporary ZIP.
inline void Task::expandZip(QIODevice &f, S dest) {
    Directory d = central(f);
    auto invalid = [&] { fail("ERR_DECRYPTION_FAILED", "ENC 内部 ZIP 结构异常或 CRC 不符"); };
    if (d.start < 0)
        invalid();
    qint64 pos = d.start, last = 0;
    QElapsedTimer timer;
    timer.start();
    B buf(256 * 1024, Qt::Uninitialized);
    for (qint64 i = 0; i < d.count; i++) {
        check();
        B c = at(f, pos, 46);
        if (c.size() != 46 || !c.startsWith("PK\001\002"))
            invalid();
        int flags = u16(c, 8), method = u16(c, 10), n = u16(c, 28), x = u16(c, 30);
        qint64 packed = u32(c, 20), size = u32(c, 24), off = u32(c, 42);
        int type = (u32(c, 38) >> 16) & 0170000;
        B name = at(f, pos + 46, n), extra = at(f, pos + 46 + n, x);
        if (n == 0 || name.size() != n || name.contains('\0') || flags & 1 || u16(c, 34))
            invalid();
        if (packed == UINT32_MAX || size == UINT32_MAX || off == UINT32_MAX) {
            int j = 0;
            while (j + 4 <= extra.size() && u16(extra, j) != 1)
                j += 4 + u16(extra, j + 2);
            if (j + 4 > extra.size())
                invalid();
            int limit = qMin<int>(extra.size(), j + 4 + u16(extra, j + 2));
            j += 4;
            for (auto v : {&size, &packed, &off})
                if (*v == UINT32_MAX) {
                    if (j + 8 > limit)
                        invalid();
                    *v = u64(extra, j);
                    j += 8;
                    if (*v < 0)
                        invalid();
                }
        }
        pos += 46 + n + x + u16(c, 32);
        if (pos > d.end || off < last || off > d.start - 30)
            invalid();
        bool dir = name.endsWith('/');
        if (type && type != (dir ? 0040000 : 0100000))
            invalid();
        S rel = S::fromUtf8(name);
        if (rel.toUtf8() != name)
            invalid();
        if (dir)
            rel.chop(1);
        static const QRegularExpression bad(
            R"rx([\\:*?"<>|\x00-\x1f]|[ .]$|^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$))rx",
            QRegularExpression::CaseInsensitiveOption);
        for (auto part : rel.split('/'))
            if (part.isEmpty() || part.contains(bad))
                fail("ERR_UNSAFE_PATH", "ENC 内含不安全文件名");
        B h = at(f, off, 30);
        if (h.size() != 30 || !h.startsWith("PK\003\004") || u16(h, 8) != method || u16(h, 6) != flags ||
            u16(h, 26) != n || at(f, off + 30, n) != name)
            invalid();
        qint64 begin = off + 30 + n + u16(h, 28);
        if (begin > d.start || packed > d.start - begin)
            invalid();
        last = begin + packed;
        if (d.offset != 0) {
            // 3.6.9 compatibility: only a single stored entry with matching local metadata.
            if (d.count != 1 || dir || method || off || last != d.start || flags & ~0x800 ||
                u32(h, 14) != u32(c, 16) || u32(h, 18) != packed || u32(h, 22) != size)
                invalid();
            note("已根据本地文件头校正 ZIP 目录偏移");
        }
        S target = dest + "/" + rel;
        if (!QDir().mkpath(dir ? target : QFileInfo(target).absolutePath()))
            throw S("创建解密目录失败");
        if (dir) {
            if (size)
                invalid();
            continue;
        }
        QFile out(target);
        if (!out.open(QIODevice::NewOnly | QIODevice::WriteOnly) || !f.seek(begin))
            throw S("无法写入解密结果");
        if (method != 0 && method != 8 && method != 93)
            throw S("ENC 内部压缩方法暂不支持 ") + S::number(method);
        z_stream zs{};
        auto zstd = method == 93 ? ZSTD_createDStream() : nullptr;
        auto freeZstd = qScopeGuard([&] {
            if (zstd)
                ZSTD_freeDStream(zstd);
        });
        if (method == 93 && (!zstd || ZSTD_isError(ZSTD_initDStream(zstd))))
            invalid();
        if (method == 8 && inflateInit2(&zs, -MAX_WBITS) != Z_OK)
            invalid();
        auto guard = qScopeGuard([&] {
            if (method == 8)
                inflateEnd(&zs);
        });
        quint32 crc = 0;
        qint64 wrote = 0;
        auto write = [&](const char *b, int count) {
            if (count > size - wrote)
                invalid();
            if (out.write(b, count) != count)
                throw S("写入失败，请检查剩余空间");
            crc = crc32(crc, (const Bytef *)b, count);
            wrote += count;
        };
        int rc = Z_OK;
        while (f.pos() < last) {
            check();
            B chunk = f.read(qMin<qint64>(1024 * 1024, last - f.pos()));
            if (chunk.isEmpty())
                invalid();
            if (!method)
                write(chunk.data(), chunk.size());
            else if (zstd) {
                NativeInput in{chunk.constData(), size_t(chunk.size()), 0};
                while (in.pos < in.size) {
                    check();
                    NativeOutput outBuf{buf.data(), size_t(buf.size()), 0};
                    size_t before = in.pos, remaining = ZSTD_decompressStream(zstd, &outBuf, &in);
                    if (ZSTD_isError(remaining) || (in.pos == before && !outBuf.pos))
                        invalid();
                    write(buf.constData(), int(outBuf.pos));
                    rc = remaining ? Z_OK : Z_STREAM_END;
                }
            } else {
                zs.next_in = (Bytef *)chunk.data();
                zs.avail_in = chunk.size();
                do {
                    zs.next_out = (Bytef *)buf.data();
                    zs.avail_out = buf.size();
                    rc = inflate(&zs, Z_NO_FLUSH);
                    if (rc == Z_BUF_ERROR && !zs.avail_in)
                        break;
                    if (rc != Z_OK && rc != Z_STREAM_END)
                        invalid();
                    write(buf.data(), buf.size() - zs.avail_out);
                    if (rc == Z_STREAM_END) {
                        if (zs.avail_in || f.pos() != last)
                            invalid();
                        break;
                    }
                    check();
                } while (zs.avail_in || !zs.avail_out);
            }
            progress("提取已验证的 ENC 内容", f.pos(), d.start, timer);
        }
        if ((method && rc != Z_STREAM_END) || crc != u32(c, 16) || wrote != size)
            invalid();
        if (!out.flush())
            throw S("解密结果写入失败");
    }
    if (pos != d.end)
        invalid();
}
