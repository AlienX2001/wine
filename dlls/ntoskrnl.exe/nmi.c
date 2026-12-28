/*
 * NMI callback registration and private dispatch.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This is callback bookkeeping; delivery lives in nmi_delivery.c.
 */

#include <string.h>

#include "ntoskrnl_private.h"
#include "wine/exception.h"

struct nmi_registration
{
    PNMI_CALLBACK callback;
    void *context;
    void *handle;
};

struct nmi_snapshot
{
    struct nmi_registration **entries;
    SIZE_T count;
    SIZE_T capacity;
};

struct nmi_reader
{
    LONG slot;
    ULONG_PTR previous_depth;
};

DECLARE_CRITICAL_SECTION(nmi_cs);
static struct nmi_snapshot nmi_snapshots[2];
static LONG nmi_active_slot;
static LONG nmi_readers[2];
static ULONG_PTR nmi_next_handle = 1;

/* Instrumentation[2] holds callback depth; use the TEB directly to avoid TLS setup in dispatch. */
/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static ULONG_PTR nmi_callback_depth(void)
{
    return (ULONG_PTR)NtCurrentTeb()->Instrumentation[2];
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_enter_reader( struct nmi_reader *reader )
{
    LONG count, observed, slot;

    for (;;)
    {
        slot = InterlockedCompareExchange( &nmi_active_slot, 0, 0 );
        count = InterlockedCompareExchange( &nmi_readers[slot], 0, 0 );
        for (;;)
        {
            if (count == MAXLONG) return STATUS_INTEGER_OVERFLOW;
            observed = InterlockedCompareExchange( &nmi_readers[slot], count + 1, count );
            if (observed == count) break;
            count = observed;
        }

        /* Validate admission before touching the slot; a writer may have flipped it. */
        if (slot == InterlockedCompareExchange( &nmi_active_slot, 0, 0 ))
        {
            reader->slot = slot;
            return STATUS_SUCCESS;
        }
        InterlockedDecrement( &nmi_readers[slot] );
    }
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static void nmi_publish( LONG slot )
{
    LONG old = InterlockedExchange( &nmi_active_slot, slot );

    /* Wait only for readers that entered the retired slot. */
    while (InterlockedCompareExchange( &nmi_readers[old], 0, 0 )) Sleep( 1 );
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static BOOL nmi_reserve_snapshot( struct nmi_snapshot *snapshot, SIZE_T count )
{
    struct nmi_registration **entries;
    SIZE_T capacity;

    if (snapshot->capacity >= count) return TRUE;
    if (count > ~(SIZE_T)0 / sizeof(*entries)) return FALSE;
    capacity = snapshot->capacity;
    if (capacity <= ~(SIZE_T)0 / 2) capacity *= 2;
    if (capacity < count) capacity = count;
    if (capacity > ~(SIZE_T)0 / sizeof(*entries)) capacity = count;
    if (!(entries = HeapAlloc( GetProcessHeap(), 0, capacity * sizeof(*entries) ))) return FALSE;
    HeapFree( GetProcessHeap(), 0, snapshot->entries );
    snapshot->entries = entries;
    snapshot->capacity = capacity;
    return TRUE;
}

/***********************************************************************
 *           KeRegisterNmiCallback   (NTOSKRNL.EXE.@)
 */
/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
void *WINAPI KeRegisterNmiCallback( PNMI_CALLBACK callback, void *context )
{
    struct nmi_registration *registration;
    struct nmi_snapshot *current, *replacement;
    void *handle = NULL;
    LONG slot;

    if (!callback || nmi_callback_depth()) return NULL;
    EnterCriticalSection( &nmi_cs );
    slot = 1 - InterlockedCompareExchange( &nmi_active_slot, 0, 0 );
    current = &nmi_snapshots[1 - slot];
    replacement = &nmi_snapshots[slot];
    if (!nmi_next_handle || current->count == ~(SIZE_T)0) goto done;
    if (!(registration = HeapAlloc( GetProcessHeap(), 0, sizeof(*registration) ))) goto done;
    if (!nmi_reserve_snapshot( replacement, current->count + 1 ))
    {
        HeapFree( GetProcessHeap(), 0, registration );
        goto done;
    }
    registration->callback = callback;
    registration->context = context;
    registration->handle = handle = (void *)nmi_next_handle++;
    replacement->entries[0] = registration;
    if (current->count)
        memcpy( replacement->entries + 1, current->entries, current->count * sizeof(*current->entries) );
    replacement->count = current->count + 1;
    nmi_publish( slot );
done:
    LeaveCriticalSection( &nmi_cs );
    return handle;
}

/***********************************************************************
 *           KeDeregisterNmiCallback   (NTOSKRNL.EXE.@)
 */
/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
NTSTATUS WINAPI KeDeregisterNmiCallback( void *handle )
{
    struct nmi_registration *registration;
    struct nmi_snapshot *current, *replacement;
    NTSTATUS status = STATUS_INVALID_HANDLE;
    SIZE_T index;
    LONG slot;

    /* Reject registration/deregistration from a callback; it can deadlock on the writer. */
    if (nmi_callback_depth()) return STATUS_INVALID_DEVICE_STATE;
    EnterCriticalSection( &nmi_cs );
    slot = 1 - InterlockedCompareExchange( &nmi_active_slot, 0, 0 );
    current = &nmi_snapshots[1 - slot];
    replacement = &nmi_snapshots[slot];
    for (index = 0; index < current->count; ++index)
        if (current->entries[index]->handle == handle) break;
    if (index == current->count) goto done;
    registration = current->entries[index];

    /* The inactive snapshot is always large enough for removal. */
    if (index)
        memcpy( replacement->entries, current->entries, index * sizeof(*current->entries) );
    if (index + 1 < current->count)
        memcpy( replacement->entries + index, current->entries + index + 1,
                (current->count - index - 1) * sizeof(*current->entries) );
    replacement->count = current->count - 1;
    nmi_publish( slot );
    HeapFree( GetProcessHeap(), 0, registration );
    status = STATUS_SUCCESS;
done:
    LeaveCriticalSection( &nmi_cs );
    return status;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static void CALLBACK nmi_leave_dispatch( BOOL normal, void *context )
{
    struct nmi_reader *reader = context;
    (void)normal;
    NtCurrentTeb()->Instrumentation[2] = (void *)reader->previous_depth;
    InterlockedDecrement( &nmi_readers[reader->slot] );
}

/* Dispatch callbacks newest-first and accumulate Handled. */
/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
NTSTATUS ntoskrnl_dispatch_nmi_callbacks( BOOLEAN handled, BOOLEAN *result )
{
    const struct nmi_snapshot *snapshot;
    struct nmi_reader reader;
    NTSTATUS status;
    SIZE_T index;

    if (!result) return STATUS_INVALID_PARAMETER;
    *result = handled;
    if ((status = nmi_enter_reader( &reader ))) return status;
    reader.previous_depth = nmi_callback_depth();
    NtCurrentTeb()->Instrumentation[2] = (void *)(reader.previous_depth + 1);
    snapshot = &nmi_snapshots[reader.slot];
    __TRY
    {
        for (index = 0; index < snapshot->count; ++index)
        {
            struct nmi_registration *registration = snapshot->entries[index];
            BOOLEAN callback_handled = registration->callback( registration->context, handled );
            handled = handled || callback_handled;
        }
        *result = handled;
    }
    __FINALLY_CTX( nmi_leave_dispatch, &reader );
    return STATUS_SUCCESS;
}
