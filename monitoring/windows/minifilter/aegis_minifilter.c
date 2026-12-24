#include <fltKernel.h>
#include <ntstrsafe.h>

#include "aegis_filter_protocol.h"

DRIVER_INITIALIZE DriverEntry;
NTSTATUS AegisFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS AegisFilterConnect(_In_ PFLT_PORT ClientPort,
                            _In_opt_ PVOID ServerPortCookie,
                            _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                            _In_ ULONG SizeOfContext,
                            _Outptr_result_maybenull_ PVOID* ConnectionCookie);
VOID AegisFilterDisconnect(_In_opt_ PVOID ConnectionCookie);
FLT_PREOP_CALLBACK_STATUS AegisPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                         _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                         _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);
FLT_PREOP_CALLBACK_STATUS AegisPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);
FLT_PREOP_CALLBACK_STATUS AegisPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

static PFLT_FILTER gFilter;
static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort;
static HANDLE gMonitorProcessId;

static const FLT_OPERATION_REGISTRATION gOperations[] = {
    { IRP_MJ_CREATE, 0, AegisPreCreate, NULL },
    { IRP_MJ_SET_INFORMATION, 0, AegisPreSetInformation, NULL },
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, AegisPreAcquireSection, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gOperations,
    AegisFilterUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static VOID AegisReportEvent(_Inout_ PFLT_CALLBACK_DATA Data, _In_ ULONG EventKind)
{
    AEGIS_FILTER_EVENT event = { 0 };
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    LARGE_INTEGER timeout;
    ULONG_PTR requestorPid;
    ULONG pathCharacters;

    if (gFilter == NULL || gClientPort == NULL || KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }

    requestorPid = FltGetRequestorProcessId(Data);
    if ((HANDLE)requestorPid == gMonitorProcessId) {
        return;
    }

    status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        return;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return;
    }

    pathCharacters = nameInfo->Name.Length / sizeof(WCHAR);
    if (pathCharacters >= AEGIS_FILTER_PATH_CAPACITY) {
        pathCharacters = AEGIS_FILTER_PATH_CAPACITY - 1;
    }

    event.ProtocolVersion = AEGIS_FILTER_PROTOCOL_VERSION;
    event.EventKind = EventKind;
    event.ProcessId = (ULONG)requestorPid;
    event.PathCharacterCount = pathCharacters;
    if (pathCharacters > 0) {
        RtlCopyMemory(event.Path, nameInfo->Name.Buffer, pathCharacters * sizeof(WCHAR));
    }
    event.Path[pathCharacters] = L'\0';
    FltReleaseFileNameInformation(nameInfo);

    timeout.QuadPart = -200000; /* 20 ms, relative timeout in 100-ns units. */
    (VOID)FltSendMessage(gFilter, &gClientPort,
        &event, sizeof(event), NULL, NULL, &timeout);
}

FLT_PREOP_CALLBACK_STATUS AegisPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                         _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                         _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    AegisReportEvent(Data, AegisFilterEventCreate);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS AegisPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    AegisReportEvent(Data, AegisFilterEventSetInformation);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS AegisPreAcquireSection(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    ULONG protection;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    protection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if ((protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0) {
        AegisReportEvent(Data, AegisFilterEventExecutableSection);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

NTSTATUS AegisFilterConnect(_In_ PFLT_PORT ClientPort,
                            _In_opt_ PVOID ServerPortCookie,
                            _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                            _In_ ULONG SizeOfContext,
                            _Outptr_result_maybenull_ PVOID* ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    if (ConnectionCookie != NULL) {
        *ConnectionCookie = NULL;
    }
    if (gClientPort != NULL) {
        return STATUS_DEVICE_BUSY;
    }
    gClientPort = ClientPort;
    gMonitorProcessId = PsGetCurrentProcessId();
    return STATUS_SUCCESS;
}

VOID AegisFilterDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gFilter != NULL && gClientPort != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
    }
    gMonitorProcessId = NULL;
}

NTSTATUS AegisFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gClientPort != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
    }
    if (gFilter != NULL) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES objectAttributes;
    PFLT_PORT serverPort = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);
    status = FltRegisterFilter(DriverObject, &gRegistration, &gFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }

    RtlInitUnicodeString(&portName, AEGIS_FILTER_PORT_NAME);
    InitializeObjectAttributes(&objectAttributes, &portName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, securityDescriptor);
    status = FltCreateCommunicationPort(gFilter, &serverPort, &objectAttributes,
        NULL, AegisFilterConnect, AegisFilterDisconnect, NULL, 1);
    FltFreeSecurityDescriptor(securityDescriptor);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }
    gServerPort = serverPort;

    status = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }
    return status;
}

