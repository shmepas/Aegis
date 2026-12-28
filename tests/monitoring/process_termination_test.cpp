#include "monitoring/windows/process/process_termination.hpp"

#include <windows.h>

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::uint64_t creation_time(HANDLE process)
{
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
    return (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::string(argv[1]) == "--child") {
        for (;;) Sleep(1000);
    }

    std::vector<wchar_t> module(32768);
    const DWORD length = GetModuleFileNameW(nullptr, module.data(), static_cast<DWORD>(module.size()));
    if (length == 0 || length >= module.size()) return 1;
    std::wstring command = L"\"" + std::wstring(module.data(), length) + L"\" --child";
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(module.data(), mutable_command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child)) {
        std::cerr << "CreateProcessW failed: " << GetLastError() << '\n';
        return 2;
    }
    CloseHandle(child.hThread);

    const std::uint64_t created = creation_time(child.hProcess);
    if (created == 0) {
        TerminateProcess(child.hProcess, 2);
        CloseHandle(child.hProcess);
        return 3;
    }
    const auto stale = aegis::monitoring::windows::terminate_process(child.dwProcessId, created + 1);
    if (stale.terminated || WaitForSingleObject(child.hProcess, 0) != WAIT_TIMEOUT) {
        TerminateProcess(child.hProcess, 3);
        CloseHandle(child.hProcess);
        std::cerr << "stale creation time was not rejected\n";
        return 4;
    }

    const auto stopped = aegis::monitoring::windows::terminate_process(child.dwProcessId, created);
    if (!stopped.terminated || WaitForSingleObject(child.hProcess, 5000) != WAIT_OBJECT_0) {
        TerminateProcess(child.hProcess, 4);
        CloseHandle(child.hProcess);
        std::cerr << "self-launched child was not terminated: " << stopped.error.toStdString() << '\n';
        return 5;
    }
    CloseHandle(child.hProcess);
    return 0;
}
