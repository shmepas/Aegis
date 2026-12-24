#define NOMINMAX

#include <windows.h>
#include <fltUser.h>
#include <strsafe.h>

#include "../minifilter/aegis_filter_protocol.h"

#include <string>
#include <algorithm>
#include <vector>

namespace {

constexpr wchar_t kServiceName[] = L"AegisFilterMonitor";
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status{};
HANDLE g_stopEvent = nullptr;
HANDLE g_port = INVALID_HANDLE_VALUE;

struct FilterMessage {
    FILTER_MESSAGE_HEADER header;
    AEGIS_FILTER_EVENT event;
};

void set_service_state(DWORD state, DWORD win32_exit_code = NO_ERROR)
{
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32_exit_code;
    g_status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_status.dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 5000 : 0;
    if (g_statusHandle != nullptr) SetServiceStatus(g_statusHandle, &g_status);
}

void append_log(const AEGIS_FILTER_EVENT& event)
{
    wchar_t program_data[MAX_PATH]{};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", program_data, ARRAYSIZE(program_data));
    if (length == 0 || length >= ARRAYSIZE(program_data)) return;

    wchar_t directory[MAX_PATH]{};
    if (FAILED(StringCchPrintfW(directory, ARRAYSIZE(directory), L"%s\\Aegis", program_data))) return;
    if (!CreateDirectoryW(directory, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return;

    wchar_t filename[MAX_PATH]{};
    if (FAILED(StringCchPrintfW(filename, ARRAYSIZE(filename), L"%s\\filter-events.log", directory))) return;
    HANDLE file = CreateFileW(filename, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME now{};
    GetLocalTime(&now);
    const wchar_t* kind = L"неизвестное событие";
    if (event.EventKind == AegisFilterEventCreate) kind = L"открытие";
    else if (event.EventKind == AegisFilterEventSetInformation) kind = L"изменение метаданных";
    else if (event.EventKind == AegisFilterEventExecutableSection) kind = L"создание исполняемой секции";

    wchar_t line[AEGIS_FILTER_PATH_CAPACITY + 160]{};
    const size_t path_length = std::min<size_t>(event.PathCharacterCount, AEGIS_FILTER_PATH_CAPACITY - 1);
    std::wstring safe_path;
    safe_path.reserve(path_length);
    for (size_t index = 0; index < path_length; ++index) {
        safe_path.push_back(static_cast<wchar_t>(event.Path[index]));
    }
    for (wchar_t& character : safe_path) {
        if (character == L'\r' || character == L'\n' || character == L'\t') character = L'_';
    }
    if (FAILED(StringCchPrintfW(line, ARRAYSIZE(line),
        L"%04u-%02u-%02u %02u:%02u:%02u\tPID=%lu\t%s\t%.*s\r\n",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
        event.ProcessId, kind, static_cast<int>(safe_path.size()), safe_path.c_str()))) {
        CloseHandle(file);
        return;
    }

    const int bytes_needed = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
    if (bytes_needed > 1) {
        std::vector<char> utf8(static_cast<size_t>(bytes_needed));
        if (WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8.data(), bytes_needed, nullptr, nullptr) > 0) {
            DWORD written = 0;
            WriteFile(file, utf8.data(), static_cast<DWORD>(bytes_needed - 1), &written, nullptr);
        }
    }
    CloseHandle(file);
}

bool wait_or_stop(HANDLE event)
{
    HANDLE handles[] = { g_stopEvent, event };
    const DWORD result = WaitForMultipleObjects(ARRAYSIZE(handles), handles, FALSE, INFINITE);
    return result == WAIT_OBJECT_0;
}

bool receive_event(AEGIS_FILTER_EVENT* event)
{
    FilterMessage message{};
    OVERLAPPED overlapped{};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (overlapped.hEvent == nullptr) return false;

    HRESULT hr = FilterGetMessage(g_port, &message.header, sizeof(message), &overlapped);
    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
        if (wait_or_stop(overlapped.hEvent)) {
            CancelIoEx(g_port, &overlapped);
            WaitForSingleObject(overlapped.hEvent, INFINITE);
            CloseHandle(overlapped.hEvent);
            return false;
        }
        DWORD transferred = 0;
        if (!GetOverlappedResult(g_port, &overlapped, &transferred, FALSE)) {
            CloseHandle(overlapped.hEvent);
            return false;
        }
    } else if (FAILED(hr)) {
        CloseHandle(overlapped.hEvent);
        return false;
    }

    *event = message.event;
    CloseHandle(overlapped.hEvent);
    return event->ProtocolVersion == AEGIS_FILTER_PROTOCOL_VERSION &&
        event->PathCharacterCount < AEGIS_FILTER_PATH_CAPACITY;
}

DWORD run_monitor()
{
    while (WaitForSingleObject(g_stopEvent, 0) != WAIT_OBJECT_0) {
        if (g_port == INVALID_HANDLE_VALUE) {
            const HRESULT result = FilterConnectCommunicationPort(AEGIS_FILTER_PORT_NAME, 0,
                nullptr, 0, nullptr, &g_port);
            if (FAILED(result)) {
                if (WaitForSingleObject(g_stopEvent, 2000) == WAIT_OBJECT_0) break;
                continue;
            }
        }

        AEGIS_FILTER_EVENT event{};
        if (receive_event(&event)) {
            append_log(event);
        } else if (WaitForSingleObject(g_stopEvent, 0) != WAIT_OBJECT_0) {
            CloseHandle(g_port);
            g_port = INVALID_HANDLE_VALUE;
        }
    }

    if (g_port != INVALID_HANDLE_VALUE) {
        CloseHandle(g_port);
        g_port = INVALID_HANDLE_VALUE;
    }
    return ERROR_SUCCESS;
}

DWORD WINAPI service_control(DWORD control, DWORD, LPVOID, LPVOID)
{
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        set_service_state(SERVICE_STOP_PENDING);
        SetEvent(g_stopEvent);
        if (g_port != INVALID_HANDLE_VALUE) CancelIoEx(g_port, nullptr);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI service_main(DWORD, LPWSTR*)
{
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, service_control, nullptr);
    if (g_statusHandle == nullptr) return;
    set_service_state(SERVICE_START_PENDING);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_stopEvent == nullptr) {
        set_service_state(SERVICE_STOPPED, GetLastError());
        return;
    }
    set_service_state(SERVICE_RUNNING);
    const DWORD result = run_monitor();
    set_service_state(SERVICE_STOPPED, result);
    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
}

BOOL WINAPI console_control(DWORD)
{
    if (g_stopEvent != nullptr) SetEvent(g_stopEvent);
    if (g_port != INVALID_HANDLE_VALUE) CancelIoEx(g_port, nullptr);
    return TRUE;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_stopEvent == nullptr) return static_cast<int>(GetLastError());

    if (argc > 1 && wcscmp(argv[1], L"--console") == 0) {
        SetConsoleCtrlHandler(console_control, TRUE);
        const DWORD result = run_monitor();
        CloseHandle(g_stopEvent);
        return static_cast<int>(result);
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), service_main },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        const DWORD error = GetLastError();
        CloseHandle(g_stopEvent);
        return static_cast<int>(error);
    }
    return 0;
}

