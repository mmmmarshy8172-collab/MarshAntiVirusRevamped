#include <fltKernel.h>

#pragma prefast(disable: __WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "No member-function pointers are used in this C driver.")

static PFLT_FILTER gFilter = NULL;
static volatile LONG gCreateCallbackCount = 0;

static FLT_PREOP_CALLBACK_STATUS
MarshPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
    LONG count;

    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    /*
     * Observation only: count create notifications, do not inspect file data,
     * retain paths, wait, pend, or alter the I/O status.
     */
    count = InterlockedIncrement(&gCreateCallbackCount);

    /* Keep debugger output bounded and free of file names or user data. */
    if ((count & 0xFF) == 0) {
        KdPrintEx((
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "MarshFsObserver: create callbacks observed=%ld\n",
            count
        ));
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    {
        IRP_MJ_CREATE,
        0,
        MarshPreCreate,
        NULL
    },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS
MarshFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    /*
     * Filter Manager invokes this callback as part of orderly filter unload.
     * No worker threads, queues, ports, or separately allocated state exist
     * in this first-stage prototype.
     */
    if (gFilter != NULL) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }

    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    MarshFilterUnload
};

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(
        DriverObject,
        &gRegistration,
        &gFilter
    );

    if (!NT_SUCCESS(status)) {
        gFilter = NULL;
        return status;
    }

    status = FltStartFiltering(gFilter);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }

    KdPrintEx((
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "MarshFsObserver: observation-only filter started\n"
    ));

    return STATUS_SUCCESS;
}
