/*
 * Userspace delivery backend for HalSendNMI. Only pinned driver-host threads
 * in this process are supported.
 */

#include "ntoskrnl_private.h"
#include "wine/exception.h"
#include "wine/unixlib.h"
#include "nmi_unixlib.h"

#ifdef __x86_64__

WINE_DEFAULT_DEBUG_CHANNEL(ntoskrnl);

struct nmi_execution
{
    SLIST_ENTRY retired_entry;
    struct list entry;
    struct nmi_unix_params transport;
    PKTHREAD thread;
    KAFFINITY affinity;
    ULONG processor;
};

DECLARE_CRITICAL_SECTION(nmi_delivery_cs);
static struct list nmi_executions = LIST_INIT(nmi_executions);
static INIT_ONCE nmi_init_once = INIT_ONCE_STATIC_INIT;
static NTSTATUS nmi_init_status = STATUS_NOT_SUPPORTED;
static SLIST_HEADER retired_executions;

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static DWORD WINAPI nmi_release_objects( void *argument )
{
    SLIST_ENTRY *entry, *next;
    struct nmi_execution *execution;

    for (;;)
    {
        for (entry = InterlockedFlushSList( &retired_executions ); entry; entry = next)
        {
            next = entry->Next;
            execution = CONTAINING_RECORD( entry, struct nmi_execution, retired_entry );
            ObDereferenceObject( execution->thread );
            HeapFree( GetProcessHeap(), 0, execution );
        }
        Sleep( 10 );
    }
    return 0;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static void retire_execution( struct nmi_execution *execution )
{
    /* Don't call wineserver from a dying target; free objects on a separate thread. */
    InterlockedPushEntrySList( &retired_executions, &execution->retired_entry );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static BOOL CALLBACK nmi_initialize( INIT_ONCE *once, void *parameter, void **context )
{
    HMODULE module;
    HANDLE worker;

    /* Keep the module and Unix bridge pinned for admitted callbacks. */
    if (!GetModuleHandleExW( GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_PIN, (const WCHAR *)nmi_initialize, &module ))
        nmi_init_status = STATUS_UNSUCCESSFUL;
    else nmi_init_status = __wine_init_unix_call();
    if (!nmi_init_status)
    {
        InitializeSListHead( &retired_executions );
        if (!(worker = CreateThread( NULL, 0, nmi_release_objects, NULL, 0, NULL )))
            nmi_init_status = STATUS_NO_MEMORY;
        else CloseHandle( worker );
    }
    return TRUE;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
NTSTATUS ntoskrnl_nmi_prepare(void)
{
    InitOnceExecuteOnce( &nmi_init_once, nmi_initialize, NULL, NULL );
    return nmi_init_status;
}

static struct nmi_execution *current_execution(void)
{
    return NtCurrentTeb()->Instrumentation[4];
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
BOOL ntoskrnl_nmi_current_processor( ULONG *processor )
{
    struct nmi_execution *execution = current_execution();
    if (!execution || !(ULONG_PTR)NtCurrentTeb()->Instrumentation[2]) return FALSE;
    *processor = execution->processor;
    return TRUE;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static DECLSPEC_NOINLINE void nmi_commit_stack(void)
{
    volatile BYTE space[0x20000];
    unsigned int i;
    for (i = 0; i < sizeof(space); i += 0x1000) space[i] = 0;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static void protect_mutation( BOOL protect )
{
    struct nmi_unix_params parameters = {0};
    NTSTATUS status;
    parameters.state = protect;
    if ((status = WINE_UNIX_CALL( nmi_unix_protect_sender, &parameters ))) RtlRaiseStatus( status );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static KAFFINITY query_affinity( struct nmi_execution *execution )
{
    GROUP_AFFINITY affinity;

    if (NtCurrentTeb()->Instrumentation[1] != execution->thread ||
        execution->thread->id.UniqueThread != ULongToHandle(GetCurrentThreadId()) ||
        execution->thread->id.UniqueProcess != ULongToHandle(GetCurrentProcessId())) return 0;
    if (NtQueryInformationThread( GetCurrentThread(), ThreadGroupInformation,
                                  &affinity, sizeof(affinity), NULL )) return 0;
    if (!affinity.Group && affinity.Mask && !(affinity.Mask & (affinity.Mask - 1)))
        return affinity.Mask;
    return 0;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static DECLSPEC_NORETURN void WINAPI nmi_delivery_entry( void *argument, const CONTEXT *interrupted,
                                                        ULONG processor, ULONG64 sequence )
{
    struct nmi_execution *execution = argument;
    struct nmi_unix_params completion = {0};
    KIRQL previous_irql = ntoskrnl_get_current_irql();
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN handled = FALSE;

    /* Capture identity before admission; dispatch must not touch Unix state. */
    if (current_execution() != execution ||
        NtCurrentTeb()->Instrumentation[1] != execution->thread ||
        execution->affinity != ((KAFFINITY)1 << processor))
        status = STATUS_INVALID_DEVICE_STATE;
    else
    {
        execution->processor = processor;
        if (!ntoskrnl_set_current_irql( 15 )) status = STATUS_INVALID_DEVICE_STATE;
        __TRY
        {
            if (!status) status = ntoskrnl_dispatch_nmi_callbacks( FALSE, &handled );
            if (!status && !handled) status = STATUS_UNHANDLED_EXCEPTION;
        }
        __EXCEPT_ALL
        {
            status = GetExceptionCode();
        }
        __ENDTRY
        if (!ntoskrnl_set_current_irql( previous_irql )) status = STATUS_INVALID_DEVICE_STATE;
    }
    completion.thread = execution->transport.thread;
    completion.sequence = sequence;
    completion.result = status;
    completion.interrupted = (CONTEXT *)interrupted;
    WINE_UNIX_CALL( nmi_unix_complete, &completion );
    /* Successful completion restores the interrupted context on Unix return. */
    RtlExitUserProcess( STATUS_INVALID_DEVICE_STATE );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
NTSTATUS ntoskrnl_nmi_thread_enter(void)
{
    struct nmi_execution *execution;
    PKTHREAD thread;
    NTSTATUS status;
    MEMORY_BASIC_INFORMATION stack;

    if (current_execution()) return STATUS_SUCCESS;
    if ((ULONG_PTR)NtCurrentTeb()->Instrumentation[2]) return STATUS_INVALID_DEVICE_STATE;
    thread = KeGetCurrentThread();
    if (!thread || thread->id.UniqueThread != ULongToHandle(GetCurrentThreadId()) ||
        thread->id.UniqueProcess != ULongToHandle(GetCurrentProcessId()))
        return STATUS_NOT_SUPPORTED;
    if ((status = ntoskrnl_nmi_prepare())) return status;
    if (!VirtualQuery( &stack, &stack, sizeof(stack) ) ||
        (ULONG_PTR)&stack < (ULONG_PTR)stack.AllocationBase + 0x24000)
        return STATUS_NOT_SUPPORTED;
    /* Grow the stack in thread context before taking delivery. */
    nmi_commit_stack();
    if (!(execution = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*execution) )))
        return STATUS_NO_MEMORY;
    execution->thread = thread;
    ObReferenceObject( thread );
    execution->transport.entry = nmi_delivery_entry;
    execution->transport.context = execution;
    if ((status = WINE_UNIX_CALL( nmi_unix_register, &execution->transport )))
    {
        retire_execution( execution );
        return status;
    }
    execution->affinity = query_affinity( execution );
    protect_mutation( TRUE );
    EnterCriticalSection( &nmi_delivery_cs );
    NtCurrentTeb()->Instrumentation[4] = execution;
    list_add_tail( &nmi_executions, &execution->entry );
    LeaveCriticalSection( &nmi_delivery_cs );
    protect_mutation( FALSE );
    return STATUS_SUCCESS;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
void ntoskrnl_nmi_thread_leave(void)
{
    struct nmi_execution *execution = current_execution();
    NTSTATUS status;

    if (!execution) return;
    if ((ULONG_PTR)NtCurrentTeb()->Instrumentation[2])
        RtlRaiseStatus( STATUS_INVALID_DEVICE_STATE );
    protect_mutation( TRUE );
    EnterCriticalSection( &nmi_delivery_cs );
    if ((status = WINE_UNIX_CALL( nmi_unix_retire, &execution->transport )))
    {
        LeaveCriticalSection( &nmi_delivery_cs );
        protect_mutation( FALSE );
        RtlRaiseStatus( status );
    }
    list_remove( &execution->entry );
    NtCurrentTeb()->Instrumentation[4] = NULL;
    LeaveCriticalSection( &nmi_delivery_cs );
    retire_execution( execution );
    protect_mutation( FALSE );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
void ntoskrnl_nmi_affinity_begin(void)
{
    if ((ULONG_PTR)NtCurrentTeb()->Instrumentation[2])
        RtlRaiseStatus( STATUS_INVALID_DEVICE_STATE );
    if (!current_execution()) return;
    protect_mutation( TRUE );
    EnterCriticalSection( &nmi_delivery_cs );
    current_execution()->affinity = 0;
    LeaveCriticalSection( &nmi_delivery_cs );
    /* Hide the owner while its host affinity changes. */
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
void ntoskrnl_nmi_affinity_end(void)
{
    KAFFINITY affinity;
    if (!current_execution()) return;
    affinity = query_affinity( current_execution() );
    EnterCriticalSection( &nmi_delivery_cs );
    current_execution()->affinity = affinity;
    LeaveCriticalSection( &nmi_delivery_cs );
    protect_mutation( FALSE );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS wait_delivery( struct nmi_unix_params *request )
{
    ULONGLONG started = GetTickCount64();
    NTSTATUS status;
    unsigned int i;

    for (;;)
    {
        status = WINE_UNIX_CALL( nmi_unix_query, request );
        if (status != STATUS_PENDING) return status ? status : request->result;
        if (GetTickCount64() - started > 2000)
        {
            status = WINE_UNIX_CALL( nmi_unix_cancel, request );
            if (status != STATUS_DEVICE_BUSY && status != STATUS_PENDING)
            {
                status = WINE_UNIX_CALL( nmi_unix_query, request );
                if (!status) return request->result;
                return status == STATUS_THREAD_IS_TERMINATING ? status : STATUS_IO_TIMEOUT;
            }
            /* An executing callback owns its frame until completion. */
        }
        /* Keep self delivery in PE code long enough for the signal to arrive. */
        for (i = 0; i < 1024; ++i) YieldProcessor();
    }
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
void WINAPI HalSendNMI( const KAFFINITY_EX *affinity )
{
    struct nmi_execution *execution, *next, *owners[64] = {0};
    struct nmi_unix_params requests[64] = {{0}};
    struct nmi_unix_params protection = {0};
    struct list retired = LIST_INIT(retired);
    KAFFINITY mask, bit, caller_affinity;
    NTSTATUS status = STATUS_SUCCESS, result;
    BOOL temporary = !current_execution();
    ULONG processor, count = 0, i;

    if ((ULONG_PTR)NtCurrentTeb()->Instrumentation[2])
        RtlRaiseStatus( STATUS_INVALID_DEVICE_STATE );
    /* Read only the header and declared word. Capacity is not initialized data. */
    if (affinity->Count > 1 || affinity->Count > affinity->Size || affinity->Reserved)
        RtlRaiseStatus( STATUS_NOT_SUPPORTED );
    if (!affinity->Count || !(mask = affinity->Bitmap[0])) return;
    if (temporary && (status = ntoskrnl_nmi_thread_enter())) RtlRaiseStatus( status );
    caller_affinity = query_affinity( current_execution() );
    protection.thread = current_execution()->transport.thread;
    protection.state = TRUE;
    if ((status = WINE_UNIX_CALL( nmi_unix_protect_sender, &protection )))
    {
        if (temporary) ntoskrnl_nmi_thread_leave();
        RtlRaiseStatus( status );
    }
    EnterCriticalSection( &nmi_delivery_cs );
    current_execution()->affinity = caller_affinity;
    LIST_FOR_EACH_ENTRY_SAFE( execution, next, &nmi_executions, struct nmi_execution, entry )
    {
        /* A terminated target can leave a dead descriptor; retire it before reuse. */
        if (WINE_UNIX_CALL( nmi_unix_query, &execution->transport ) == STATUS_THREAD_IS_TERMINATING)
        {
            if ((status = WINE_UNIX_CALL( nmi_unix_retire, &execution->transport ))) goto done;
            list_remove( &execution->entry );
            list_add_tail( &retired, &execution->entry );
            continue;
        }
        if (!(execution->affinity & mask)) continue;
        for (processor = 0; processor < 64; ++processor)
        {
            bit = (KAFFINITY)1 << processor;
            if (!(execution->affinity & bit)) continue;
            if (owners[processor]) { status = STATUS_NOT_SUPPORTED; goto done; }
            owners[processor] = execution;
        }
    }
    /* Resolve all targets before sending any delivery. */
    for (processor = 0; processor < 64; ++processor)
        if ((mask & ((KAFFINITY)1 << processor)) && !owners[processor])
        { status = STATUS_NOT_SUPPORTED; goto done; }
    for (processor = 0; processor < 64; ++processor)
    {
        if (!(mask & ((KAFFINITY)1 << processor))) continue;
        requests[count].thread = owners[processor]->transport.thread;
        requests[count].processor = processor;
        status = WINE_UNIX_CALL( nmi_unix_request, &requests[count] );
        if (status) break;
        owners[processor]->transport.sequence = requests[count].sequence;
        ++count;
    }
    for (i = 0; i < count; ++i)
    {
        result = wait_delivery( &requests[i] );
        if (!status) status = result;
    }
done:
    LeaveCriticalSection( &nmi_delivery_cs );
    LIST_FOR_EACH_ENTRY_SAFE( execution, next, &retired, struct nmi_execution, entry )
    {
        list_remove( &execution->entry );
        retire_execution( execution );
    }
    protection.state = FALSE;
    result = WINE_UNIX_CALL( nmi_unix_protect_sender, &protection );
    if (!status) status = result;
    if (temporary) ntoskrnl_nmi_thread_leave();
    if (status)
    {
        WARN("NMI delivery unavailable or failed, mask %I64x status %#lx.\n", (ULONGLONG)mask, status);
        RtlRaiseStatus( status );
    }
}

#else
NTSTATUS ntoskrnl_nmi_prepare(void) { return STATUS_NOT_SUPPORTED; }
NTSTATUS ntoskrnl_nmi_thread_enter(void) { return STATUS_NOT_SUPPORTED; }
void ntoskrnl_nmi_thread_leave(void) {}
void ntoskrnl_nmi_affinity_begin(void) {}
void ntoskrnl_nmi_affinity_end(void) {}
BOOL ntoskrnl_nmi_current_processor( ULONG *processor ) { return FALSE; }
#endif
