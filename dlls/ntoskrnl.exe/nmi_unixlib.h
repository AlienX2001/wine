/* Private driver-host interruption transport. Not a Windows driver ABI. */
#ifndef __WINE_NTOSKRNL_NMI_UNIXLIB_H
#define __WINE_NTOSKRNL_NMI_UNIXLIB_H

#define NMI_MAX_PHYSICAL_MEMORY_RANGES 4096

enum nmi_unix_call
{
    nmi_unix_register,
    nmi_unix_request,
    nmi_unix_query,
    nmi_unix_cancel,
    nmi_unix_retire,
    nmi_unix_complete,
    nmi_unix_protect_sender,
    nmi_unix_physical_memory_ranges,
};

struct nmi_unix_params
{
    void *thread;
    void *entry;
    void *context;
    CONTEXT *interrupted;
    ULONG64 sequence;
    ULONG processor;
    ULONG state;
    NTSTATUS result;
};

struct physical_memory_range_unix
{
    ULONGLONG base_address;
    ULONGLONG number_of_bytes;
};

struct physical_memory_ranges_params
{
    ULONGLONG target_bytes;
    struct physical_memory_range_unix *ranges;
    ULONG page_size;
    ULONG capacity;
    ULONG count;
};

#endif
