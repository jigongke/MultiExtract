#pragma once
#include "core.hpp"

// Each helper writes into a fresh pagefile-backed mapping. Only the parent
// consumes the payload, after the helper exits with a verified MAC.
class RamZip {
    static inline std::mutex gate;
    static inline quint64 reserved = 0;
    HANDLE handle = nullptr;
    const char *view = nullptr;
    quint64 capacity = 0;
public:
    // -1 selects automatic mode, 0 uses disk. A changed budget affects future allocations only.
    static inline std::atomic_int limitMiB{-1};
    static quint64 budget(quint64 total) {
        const int limit = limitMiB.load();
        return limit < 0 ? total / 3 : qMin<quint64>(total, quint64(limit) << 20);
    }
    S name;
    RamZip(const RamZip &) = delete;
    explicit RamZip(qint64 bytes) {
        if (bytes <= 8 || qEnvironmentVariableIsSet("ME_DISK_ONLY"))
            return;
        std::lock_guard lock(gate);
        MEMORYSTATUSEX m{};
        m.dwLength = sizeof(m);
        const quint64 size = bytes;
        if (!GlobalMemoryStatusEx(&m) || size + reserved > budget(m.ullTotalPhys) ||
            size + reserved + (4ULL << 30) > m.ullAvailPhys ||
            size + (3ULL << 30) > m.ullAvailPageFile)
            return;
        name = "ME-RAM-" + id();
        handle = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                    DWORD(size >> 32), DWORD(size), wide(name));
        if (!handle)
            return;
        if (GetLastError() != ERROR_ALREADY_EXISTS)
            view = static_cast<const char *>(MapViewOfFile(handle, FILE_MAP_READ, 0, 0, size));
        if (!view) {
            CloseHandle(handle);
            handle = nullptr;
            return;
        }
        capacity = size;
        reserved += size;
    }
    bool ready() const { return view != nullptr; }
    B data() const {
        qint64 n = 0;
        memcpy(&n, view, sizeof(n));
        if (n <= 0 || quint64(n) > capacity - 8)
            throw S("内存暂存长度异常");
        return B::fromRawData(view + 8, n);
    }
    void release() {
        if (!handle) return;
        UnmapViewOfFile(view);
        CloseHandle(handle);
        handle = nullptr;
        view = nullptr;
        std::lock_guard lock(gate);
        reserved -= capacity;
    }
    ~RamZip() { release(); }
};
