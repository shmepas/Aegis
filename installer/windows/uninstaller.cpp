#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <tlhelp32.h>

#include "installer/core/install_transaction.hpp"

#include <filesystem>
#include <cwchar>
#include <string>
#include <vector>

namespace {

constexpr wchar_t uninstall_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Aegis-Preview";

std::wstring module_path()
{
    std::vector<wchar_t> path(32768);
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    return length == 0 || length >= path.size() ? std::wstring{} : std::wstring(path.data(), length);
}

std::wstring quote(const std::wstring& value)
{
    std::wstring result = L"\"";
    for (const wchar_t ch : value) {
        if (ch == L'"') result += L'\\';
        result += ch;
    }
    result += L'"';
    return result;
}

bool wait_for_parent(DWORD pid)
{
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (parent == nullptr) return GetLastError() == ERROR_INVALID_PARAMETER;
    const DWORD result = WaitForSingleObject(parent, 30000);
    CloseHandle(parent);
    return result == WAIT_OBJECT_0;
}

std::wstring utf8_to_wide(const std::string& value)
{
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return L"Неизвестная ошибка удаления.";
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), size);
    return result;
}

std::wstring known_folder(REFKNOWNFOLDERID id)
{
    PWSTR path = nullptr;
    if (SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &path) != S_OK) return {};
    std::wstring result(path);
    CoTaskMemFree(path);
    return result;
}

void delete_link_if_owned(const std::filesystem::path& link_path,
                          const std::filesystem::path& expected_target)
{
    if (!std::filesystem::is_regular_file(link_path)) return;
    IShellLinkW* link = nullptr;
    if (CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)) != S_OK) return;
    IPersistFile* file = nullptr;
    if (link->QueryInterface(IID_PPV_ARGS(&file)) != S_OK) { link->Release(); return; }
    if (file->Load(link_path.c_str(), STGM_READ) == S_OK) {
        std::vector<wchar_t> target(32768);
        WIN32_FIND_DATAW data{};
        if (link->GetPath(target.data(), static_cast<int>(target.size()), &data, SLGP_RAWPATH) == S_OK &&
            std::filesystem::path(target.data()).lexically_normal() == expected_target.lexically_normal())
            DeleteFileW(link_path.c_str());
    }
    file->Release();
    link->Release();
}

void remove_user_shortcuts(const std::filesystem::path& root)
{
    const auto expected = root / L"Aegis.exe";
    const auto desktop = known_folder(FOLDERID_Desktop);
    const auto programs = known_folder(FOLDERID_Programs);
    if (!desktop.empty()) delete_link_if_owned(std::filesystem::path(desktop) / L"Aegis.lnk", expected);
    if (!programs.empty()) {
        const auto menu = std::filesystem::path(programs) / L"Aegis";
        delete_link_if_owned(menu / L"Aegis.lnk", expected);
        std::error_code ec;
        std::filesystem::remove(menu, ec);
    }
}

int worker(const std::filesystem::path& root, DWORD parent_pid, const std::wstring& self)
{
    if (!wait_for_parent(parent_pid)) {
        MessageBoxW(nullptr, L"Не удалось безопасно передать удаление вспомогательному процессу.", L"Aegis", MB_OK | MB_ICONERROR);
        return 2;
    }
    remove_user_shortcuts(root);
    std::string error;
    const bool removed = aegis::installer::uninstall_files(root, error);
    if (removed) {
        RegDeleteKeyW(HKEY_CURRENT_USER, uninstall_key);
        MoveFileExW(self.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        const std::wstring message = error.empty()
            ? L"Aegis удалён. Настройки и карантин оставлены."
            : utf8_to_wide(error) + L"\nНастройки и карантин оставлены.";
        MessageBoxW(nullptr, message.c_str(), L"Aegis", MB_OK | MB_ICONINFORMATION);
        return 0;
    }
    MessageBoxW(nullptr, utf8_to_wide(error).c_str(), L"Удаление Aegis не завершено", MB_OK | MB_ICONWARNING);
    return 3;
}

} // namespace

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int)
{
    const std::wstring self = module_path();
    if (self.empty()) return 1;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv == nullptr) return 1;
    if (argc >= 4 && std::wstring(argv[1]) == L"--uninstall-worker") {
        const std::filesystem::path root(argv[2]);
        const DWORD parent = static_cast<DWORD>(_wtoi(argv[3]));
        LocalFree(argv);
        return worker(root, parent, self);
    }
    LocalFree(argv);
    const auto root = std::filesystem::path(self).parent_path();
    if (MessageBoxW(nullptr, L"Удалить Aegis? Настройки и карантин останутся.", L"Удаление Aegis", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
        return 0;

    const wchar_t* local = _wgetenv(L"LOCALAPPDATA");
    if (local == nullptr || *local == L'\0') return 1;
    const auto temp = std::filesystem::path(local) / L"Temp" / (L"AegisUninstall-" + std::to_wstring(GetCurrentProcessId()) + L".exe");
    if (!CopyFileW(self.c_str(), temp.c_str(), TRUE)) {
        MessageBoxW(nullptr, L"Не удалось подготовить безопасное удаление.", L"Aegis", MB_OK | MB_ICONERROR);
        return 1;
    }
    std::wstring command = quote(temp.wstring()) + L" --uninstall-worker " + quote(root.wstring()) + L" " + std::to_wstring(GetCurrentProcessId());
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(temp.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, temp.parent_path().c_str(), &startup, &process)) {
        DeleteFileW(temp.c_str());
        MessageBoxW(nullptr, L"Не удалось запустить помощник удаления.", L"Aegis", MB_OK | MB_ICONERROR);
        return 1;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
