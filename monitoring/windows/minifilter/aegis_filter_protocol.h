#pragma once

#define AEGIS_FILTER_PORT_NAME L"\\AegisFilterPort"
#define AEGIS_FILTER_PROTOCOL_VERSION 1u
#define AEGIS_FILTER_PATH_CAPACITY 520u

typedef unsigned long AEGIS_U32;
typedef unsigned short AEGIS_WCHAR;

typedef enum _AEGIS_FILTER_EVENT_KIND {
    AegisFilterEventCreate = 1,
    AegisFilterEventSetInformation = 2,
    AegisFilterEventExecutableSection = 3
} AEGIS_FILTER_EVENT_KIND;

typedef struct _AEGIS_FILTER_EVENT {
    AEGIS_U32 ProtocolVersion;
    AEGIS_U32 EventKind;
    AEGIS_U32 ProcessId;
    AEGIS_U32 PathCharacterCount;
    AEGIS_WCHAR Path[AEGIS_FILTER_PATH_CAPACITY];
} AEGIS_FILTER_EVENT, *PAEGIS_FILTER_EVENT;

