// Single-file distribution of the same dynamically linked preview.
// The portable folder is also distributed for replacing individual Qt DLLs.
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <atomic>
#include <string>
#include <vector>
#include <zlib.h>
#include "payload.h"
namespace fs = std::filesystem;
using W = std::wstring;
static void unpack(const fs::path &dir) {
    for (const auto &entry : payload)
        fs::create_directories((dir / entry.name).parent_path());
    std::atomic_size_t index{0};
    auto worker = [&] {
      for (;;) {
        const auto i = index.fetch_add(1);
        if (i >= std::size(payload))
            return;
        const auto &entry = payload[i];
        HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(entry.number), RT_RCDATA);
        if (!resource)
            throw 1;
        auto source = (const Bytef *)LockResource(LoadResource(nullptr, resource));
        uLong size = entry.size;
        std::vector<Bytef> buffer(size);
        if (!source || uncompress(buffer.data(), &size, source, SizeofResource(nullptr, resource)) != Z_OK ||
            size != entry.size)
            throw 1;
        auto dest = dir / entry.name;
        std::ofstream out(dest, std::ios::binary);
        out.write((char *)buffer.data(), size);
        out.close();
        if (!out)
            throw 1;
      }
    };
    std::vector<std::future<void>> threads;
    for (unsigned i = 1; i < std::min(3u, std::thread::hardware_concurrency()); ++i) {
        try {
            threads.emplace_back(std::async(std::launch::async, worker));
        } catch (const std::system_error &) {
            break;
        }
    }
    worker();
    for (auto &thread : threads)
        thread.get();
}
int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR args, int) {
    fs::path temp;
    try {
        wchar_t own[32768], local[MAX_PATH], tag[48];
        GUID guid;
        if (!GetModuleFileNameW(nullptr, own, 32768) ||
            FAILED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local)) ||
            FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, tag, 48))
            throw 1;
        auto dir = fs::path(local) / L"MultiExtractNative" / L"Runtime" / tag;
        if (!fs::create_directories(dir))
            throw 1;
        temp = dir;
        unpack(dir);
        W app = (dir / L"MultiExtract.exe").wstring();
        W cmd = L"\"" + app + L"\" " + args;
        SetEnvironmentVariableW(L"MULTIEXTRACT_PREVIEW_LAUNCHER", own);
        STARTUPINFOW startup{};
        startup.cb = sizeof startup;
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(app.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup,
                            &process))
            throw 1;
        CloseHandle(process.hThread);
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(process.hProcess, &code);
        CloseHandle(process.hProcess);
        std::error_code ec;
        fs::remove_all(temp, ec);
        return code;
    } catch (...) {
        std::error_code ec;
        if (!temp.empty())
            fs::remove_all(temp, ec);
        MessageBoxW(nullptr, L"无法展开或启动破壳解压。请确认本地可用空间和权限，或使用文件夹版。",
                    L"MultiExtract", MB_ICONERROR);
        return 1;
    }
}
