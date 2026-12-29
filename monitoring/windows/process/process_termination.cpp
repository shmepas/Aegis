#include "monitoring/windows/process/process_termination.hpp"

#ifdef Q_OS_WIN
#include <windows.h>

#include <QFileInfo>

#include <array>
#include <algorithm>
#include <vector>

namespace aegis::monitoring::windows {
namespace {

class ProcessHandle final {
public:
    explicit ProcessHandle(HANDLE value) : value_(value) {}
    ~ProcessHandle() { if (value_ != nullptr) CloseHandle(value_); }
    HANDLE get() const { return value_; }
private:
    HANDLE value_{};
};

QString error_text(DWORD code)
{
    std::array<wchar_t, 512> buffer{};
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, 0, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr);
    const QString message = length == 0 ? QStringLiteral("ошибка Windows %1").arg(code)
                                        : QString::fromWCharArray(buffer.data(), static_cast<qsizetype>(length)).trimmed();
    return message;
}

std::uint64_t creation_time(HANDLE process, bool* ok)
{
    FILETIME created{}, exited{}, kernel{}, user{};
    *ok = GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE;
    if (!*ok) return 0;
    return (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
}

bool protected_name(const QString& path)
{
    static const std::array<QString, 7> names{
        QStringLiteral("system"), QStringLiteral("system idle process"), QStringLiteral("smss.exe"),
        QStringLiteral("csrss.exe"), QStringLiteral("wininit.exe"), QStringLiteral("winlogon.exe"),
        QStringLiteral("lsass.exe")
    };
    const QString name = QFileInfo(path).fileName().toCaseFolded();
    return name == QStringLiteral("aegis.exe") || name == QStringLiteral("services.exe") ||
        std::find(names.begin(), names.end(), name) != names.end();
}

} // namespace

TerminationResult terminate_process(std::uint32_t pid, std::uint64_t expected_creation_time)
{
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId())
        return {false, QStringLiteral("Системный процесс или сам Aegis завершать нельзя.")};
    if (expected_creation_time == 0)
        return {false, QStringLiteral("Нет времени создания процесса; сверка PID невозможна.")};

    ProcessHandle process(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (process.get() == nullptr)
        return {false, QStringLiteral("Не удалось открыть процесс: %1").arg(error_text(GetLastError()))};

    bool time_ok = false;
    if (creation_time(process.get(), &time_ok) != expected_creation_time || !time_ok)
        return {false, QStringLiteral("Процесс уже завершился или PID успел перейти другому процессу.")};

    std::vector<wchar_t> path(32768);
    DWORD length = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process.get(), 0, path.data(), &length))
        return {false, QStringLiteral("Не удалось проверить путь процесса: %1").arg(error_text(GetLastError()))};
    if (protected_name(QString::fromWCharArray(path.data(), static_cast<qsizetype>(length))))
        return {false, QStringLiteral("Критический системный процесс или Aegis завершать нельзя.")};
    if (!TerminateProcess(process.get(), 1))
        return {false, QStringLiteral("Windows отказала в завершении процесса: %1").arg(error_text(GetLastError()))};
    return {true, {}};
}

} // namespace aegis::monitoring::windows
#else
namespace aegis::monitoring::windows {
TerminationResult terminate_process(std::uint32_t, std::uint64_t)
{
    return {false, QStringLiteral("Завершение процессов доступно только в Windows.")};
}
} // namespace aegis::monitoring::windows
#endif
