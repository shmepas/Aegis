#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

    constexpr std::array<char, 8> footer_magic{ 'A', 'E', 'G', 'I', 'S', 'C', 'A', 'B' };

    std::wstring quote(const std::wstring& value)
    {
        return L"\"" + value + L"\"";
    }

    bool run_and_wait(const std::wstring& application, std::wstring command, const std::wstring& directory,
        bool hide_window)
    {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (hide_window) {
            startup.dwFlags = STARTF_USESHOWWINDOW;
            startup.wShowWindow = SW_HIDE;
        }
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(application.c_str(), command.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, directory.c_str(), &startup, &process)) return false;
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(process.hProcess, &code);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return code == 0;
    }

    std::filesystem::path make_temp_directory()
    {
        std::array<wchar_t, MAX_PATH + 1> temp{};
        const DWORD length = GetTempPathW(static_cast<DWORD>(temp.size()), temp.data());
        if (length == 0 || length >= temp.size()) return {};
        GUID id{};
        if (CoCreateGuid(&id) != S_OK) return {};
        std::array<wchar_t, 40> text{};
        if (StringFromGUID2(id, text.data(), static_cast<int>(text.size())) == 0) return {};
        std::wstring name = L"AegisSetup-";
        for (const wchar_t ch : text) {
            if (ch == L'\0') break;
            if (ch != L'{' && ch != L'}' && ch != L'-') name.push_back(ch);
        }
        const auto path = std::filesystem::path(temp.data()) / name;
        if (!CreateDirectoryW(path.c_str(), nullptr)) return {};
        return path;
    }

    bool extract_embedded_cabinet(const std::filesystem::path& self,
        const std::filesystem::path& cabinet,
        std::wstring& error)
    {
        std::ifstream input(self, std::ios::binary);
        if (!input) { error = L"Не удалось прочитать файл установщика."; return false; }
        input.seekg(0, std::ios::end);
        const auto end = input.tellg();
        const auto end_offset = static_cast<std::streamoff>(end);
        if (end_offset < 16) { error = L"В установщике не найден пакет."; return false; }
        input.seekg(end - static_cast<std::streamoff>(16));
        std::uint64_t size{};
        std::array<char, 8> magic{};
        input.read(reinterpret_cast<char*>(&size), sizeof(size));
        input.read(magic.data(), static_cast<std::streamsize>(magic.size()));
        if (!input || magic != footer_magic || size == 0 || size > static_cast<std::uint64_t>(end_offset - 16)) {
            error = L"Пакет установщика повреждён.";
            return false;
        }
        const auto start = end_offset - 16 - static_cast<std::streamoff>(size);
        input.clear();
        input.seekg(start);
        std::ofstream output(cabinet, std::ios::binary | std::ios::trunc);
        std::vector<char> buffer(1024 * 1024);
        std::uint64_t remaining = size;
        while (remaining != 0 && input && output) {
            const auto count = static_cast<std::streamsize>(std::min<std::uint64_t>(remaining, buffer.size()));
            input.read(buffer.data(), count);
            const auto read = input.gcount();
            if (read <= 0) break;
            output.write(buffer.data(), read);
            remaining -= static_cast<std::uint64_t>(read);
        }
        output.close();
        if (!input || !output || remaining != 0) { error = L"Не удалось извлечь пакет установщика."; return false; }
        return true;
    }

} // namespace

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int)
{
    std::vector<wchar_t> self_text(32768);
    const DWORD length = GetModuleFileNameW(nullptr, self_text.data(), static_cast<DWORD>(self_text.size()));
    if (length == 0 || length >= self_text.size()) {
        MessageBoxW(nullptr, L"Не удалось определить путь установщика.", L"Aegis", MB_OK | MB_ICONERROR);
        return 1;
    }
    const auto temp = make_temp_directory();
    if (temp.empty()) {
        MessageBoxW(nullptr, L"Не удалось создать временную папку.", L"Aegis", MB_OK | MB_ICONERROR);
        return 1;
    }
    const auto cabinet = temp / L"payload.cab";
    std::wstring error;
    if (!extract_embedded_cabinet(self_text.data(), cabinet, error)) {
        MessageBoxW(nullptr, error.c_str(), L"Aegis — ошибка распаковки", MB_OK | MB_ICONERROR);
        std::error_code ignored;
        std::filesystem::remove_all(temp, ignored);
        return 1;
    }
    std::array<wchar_t, MAX_PATH + 1> system{};
    const UINT system_length = GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size()));
    if (system_length == 0 || system_length >= system.size()) {
        MessageBoxW(nullptr, L"Не удалось найти встроенный распаковщик Windows.", L"Aegis", MB_OK | MB_ICONERROR);
        std::error_code ignored;
        std::filesystem::remove_all(temp, ignored);
        return 1;
    }
    const std::wstring expand = (std::filesystem::path(system.data()) / L"expand.exe").wstring();
    const auto extract_command = quote(expand) + L" -F:* " + quote(cabinet.wstring()) + L" " + quote(temp.wstring());
    if (!run_and_wait(expand, extract_command, temp.wstring(), true)) {
        MessageBoxW(nullptr, L"Windows не смогла распаковать пакет Aegis.", L"Aegis — ошибка распаковки", MB_OK | MB_ICONERROR);
        std::error_code ignored;
        std::filesystem::remove_all(temp, ignored);
        return 1;
    }
    std::error_code ignored;
    std::filesystem::remove(cabinet, ignored);
    int argument_count = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argument_count);
    const bool verification_mode = arguments != nullptr && argument_count == 2 &&
        std::wstring(arguments[1]) == L"--verify-package";
    if (arguments != nullptr) LocalFree(arguments);
    if (verification_mode) {
        const bool valid = std::filesystem::is_regular_file(temp / L"AegisSetupUi.exe") &&
            std::filesystem::is_regular_file(temp / L"aegis-payload.manifest");
        std::filesystem::remove_all(temp, ignored);
        return valid ? 0 : 1;
    }
    const auto setup = temp / L"AegisSetupUi.exe";
    const bool launched = run_and_wait(setup.wstring(), quote(setup.wstring()), temp.wstring(), false);
    std::filesystem::remove_all(temp, ignored);
    return launched ? 0 : 1;
}