#include "monitoring/windows/process/process_snapshot.hpp"

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <vector>

namespace aegis::monitoring::windows {

ProcessSnapshot collect_process_snapshot()
{
    ProcessSnapshot snapshot;
    const HANDLE handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        snapshot.error = QStringLiteral("Не удалось получить снимок процессов (ошибка %1).").arg(GetLastError());
        return snapshot;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(handle, &entry)) {
        do {
            ProcessRecord process;
            process.pid = entry.th32ProcessID;
            process.parent_pid = entry.th32ParentProcessID;
            process.name = QString::fromWCharArray(entry.szExeFile);
            HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process.pid);
            if (process_handle == nullptr) {
                process.path_error = QStringLiteral("Нет доступа к процессу (ошибка %1).").arg(GetLastError());
            } else {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (GetProcessTimes(process_handle, &created, &exited, &kernel, &user))
                    process.creation_time = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
                std::vector<wchar_t> path(32768);
                DWORD length = static_cast<DWORD>(path.size());
                if (QueryFullProcessImageNameW(process_handle, 0, path.data(), &length))
                    process.path = QString::fromWCharArray(path.data(), static_cast<qsizetype>(length));
                else
                    process.path_error = QStringLiteral("Путь недоступен (ошибка %1).").arg(GetLastError());
                CloseHandle(process_handle);
            }
            snapshot.processes.push_back(std::move(process));
        } while (Process32NextW(handle, &entry));
    }
    CloseHandle(handle);

    const auto add_connection = [&snapshot](DWORD pid, const QString& text) {
        const auto it = std::find_if(snapshot.processes.begin(), snapshot.processes.end(),
                                     [pid](const ProcessRecord& process) { return process.pid == pid; });
        if (it != snapshot.processes.end()) it->connections.push_back(text);
    };

    ULONG size = 0;
    DWORD result = GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (result == ERROR_INSUFFICIENT_BUFFER && size != 0) {
        std::vector<unsigned char> bytes(size);
        result = GetExtendedTcpTable(reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(bytes.data()), &size, FALSE,
                                     AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (result == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(bytes.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                if (row.dwState != MIB_TCP_STATE_ESTAB) continue;
                IN_ADDR local{row.dwLocalAddr};
                IN_ADDR remote{row.dwRemoteAddr};
                wchar_t local_text[INET_ADDRSTRLEN]{};
                wchar_t remote_text[INET_ADDRSTRLEN]{};
                if (InetNtopW(AF_INET, &local, local_text, INET_ADDRSTRLEN) == nullptr ||
                    InetNtopW(AF_INET, &remote, remote_text, INET_ADDRSTRLEN) == nullptr) continue;
                const QString text = QStringLiteral("TCP %1:%2 → %3:%4")
                    .arg(QString::fromWCharArray(local_text)).arg(ntohs(static_cast<u_short>(row.dwLocalPort)))
                    .arg(QString::fromWCharArray(remote_text)).arg(ntohs(static_cast<u_short>(row.dwRemotePort)));
                add_connection(row.dwOwningPid, text);
            }
        }
    }
    bool network_error = result != NO_ERROR;

    size = 0;
    result = GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (result == ERROR_INSUFFICIENT_BUFFER && size != 0) {
        std::vector<unsigned char> bytes(size);
        result = GetExtendedUdpTable(reinterpret_cast<PMIB_UDPTABLE_OWNER_PID>(bytes.data()), &size, FALSE,
                                     AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (result == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(bytes.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const auto& row = table->table[i];
                IN_ADDR local{row.dwLocalAddr};
                wchar_t local_text[INET_ADDRSTRLEN]{};
                if (InetNtopW(AF_INET, &local, local_text, INET_ADDRSTRLEN) == nullptr) continue;
                const QString text = QStringLiteral("UDP %1:%2")
                    .arg(QString::fromWCharArray(local_text)).arg(ntohs(static_cast<u_short>(row.dwLocalPort)));
                add_connection(row.dwOwningPid, text);
            }
        }
    }
    network_error |= result != NO_ERROR;
    if (network_error) {
        snapshot.error = QStringLiteral("Не удалось полностью прочитать таблицы IPv4-подключений.");
        for (auto& process : snapshot.processes) process.connections_error = snapshot.error;
    }
    return snapshot;
}

} // namespace aegis::monitoring::windows
#else
namespace aegis::monitoring::windows {
ProcessSnapshot collect_process_snapshot()
{
    ProcessSnapshot snapshot;
    snapshot.error = QStringLiteral("Сбор процессов пока поддерживается только в Windows.");
    return snapshot;
}
} // namespace aegis::monitoring::windows
#endif
