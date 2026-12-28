/* Unix bridge for driver-host NMI delivery. */
#if 0
#pragma makedep unix
#endif

#include "config.h"
#if defined(__linux__)
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif
#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
#include "winternl.h"
#include "wine/unixlib.h"
#include "nmi_unixlib.h"

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_register( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_register( params->entry, params->context,
                              (struct ntdll_nmi_thread **)&params->thread );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_request( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_request( params->thread, params->processor, &params->sequence );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_query( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_query( params->thread, params->sequence,
                          (enum ntdll_nmi_state *)&params->state, &params->result );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_cancel( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_cancel( params->thread, params->sequence );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_retire( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_retire( params->thread );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_complete( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_complete( params->thread, params->sequence, params->result, params->interrupted );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_protect_sender( void *args )
{
#if defined(__linux__) && defined(__x86_64__)
    struct nmi_unix_params *params = args;
    return ntdll_nmi_protect_sender( params->thread, params->state );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

#if defined(__linux__)

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static BOOL memmap_entry_name( const char *name )
{
    const char *p;

    if (!*name) return FALSE;
    for (p = name; *p; ++p) if (*p < '0' || *p > '9') return FALSE;
    return TRUE;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static BOOL read_memmap_text( const char *entry, const char *name, char *buffer, size_t size )
{
    char path[512];
    size_t length;
    FILE *file;
    int ret;

    ret = snprintf( path, sizeof(path), "/sys/firmware/memmap/%s/%s", entry, name );
    if (ret < 0 || ret >= sizeof(path)) return FALSE;
    if (!(file = fopen( path, "r" ))) return FALSE;
    if (!fgets( buffer, size, file ))
    {
        fclose( file );
        return FALSE;
    }
    fclose( file );
    length = strlen( buffer );
    while (length && (buffer[length - 1] == '\n' || buffer[length - 1] == '\r'))
        buffer[--length] = 0;
    return TRUE;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static BOOL read_memmap_value( const char *entry, const char *name, ULONGLONG *value )
{
    char buffer[64], *end;
    unsigned long long parsed;

    if (!read_memmap_text( entry, name, buffer, sizeof(buffer) )) return FALSE;
    errno = 0;
    parsed = strtoull( buffer, &end, 0 );
    if (errno || end == buffer) return FALSE;
    while (*end == ' ' || *end == '\t') ++end;
    if (*end) return FALSE;
    *value = parsed;
    return TRUE;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static int compare_physical_memory_ranges( const void *left, const void *right )
{
    const struct physical_memory_range_unix *a = left, *b = right;

    if (a->base_address < b->base_address) return -1;
    if (a->base_address > b->base_address) return 1;
    if (a->number_of_bytes < b->number_of_bytes) return -1;
    return a->number_of_bytes > b->number_of_bytes;
}

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS collect_physical_memory_ranges( struct physical_memory_ranges_params *params )
{
    struct physical_memory_range_unix *ranges = NULL, *resized;
    ULONGLONG start, end, aligned_start, aligned_end, previous_end, remaining;
    ULONG count = 0, allocated = 0, merged = 0, output = 0, i;
    BOOL malformed = FALSE;
    struct dirent *entry;
    char type[32];
    DIR *directory;
    NTSTATUS status;

    params->count = 0;
    if (!params->page_size || (params->page_size & (params->page_size - 1)) ||
            !params->target_bytes || params->target_bytes % params->page_size)
        return STATUS_INVALID_PARAMETER;
    if (!(directory = opendir( "/sys/firmware/memmap" ))) return STATUS_NOT_SUPPORTED;

    status = STATUS_SUCCESS;
    while ((entry = readdir( directory )))
    {
        if (!memmap_entry_name( entry->d_name )) continue;
        if (!read_memmap_text( entry->d_name, "type", type, sizeof(type) ) ||
                strcmp( type, "System RAM" ))
            continue;
        if (!read_memmap_value( entry->d_name, "start", &start ) ||
                !read_memmap_value( entry->d_name, "end", &end ) || end < start ||
                end == ~(ULONGLONG)0 || start > ~(ULONGLONG)0 - (params->page_size - 1))
        {
            malformed = TRUE;
            continue;
        }

        aligned_start = (start + params->page_size - 1) & ~((ULONGLONG)params->page_size - 1);
        aligned_end = (end + 1) & ~((ULONGLONG)params->page_size - 1);
        if (aligned_start < params->page_size) aligned_start = params->page_size;
        if (aligned_end <= aligned_start) continue;

        if (count == allocated)
        {
            ULONG new_allocated = allocated ? allocated * 2 : 16;

            if (new_allocated > NMI_MAX_PHYSICAL_MEMORY_RANGES)
            {
                status = STATUS_NOT_SUPPORTED;
                break;
            }
            if (!(resized = realloc( ranges, new_allocated * sizeof(*ranges) )))
            {
                status = STATUS_NO_MEMORY;
                break;
            }
            ranges = resized;
            allocated = new_allocated;
        }
        ranges[count].base_address = aligned_start;
        ranges[count].number_of_bytes = aligned_end - aligned_start;
        ++count;
    }
    closedir( directory );

    if (status || malformed || !count)
    {
        free( ranges );
        return status ? status : STATUS_NOT_SUPPORTED;
    }

    qsort( ranges, count, sizeof(*ranges), compare_physical_memory_ranges );
    for (i = 0; i < count; ++i)
    {
        if (merged)
        {
            previous_end = ranges[merged - 1].base_address + ranges[merged - 1].number_of_bytes;
            if (ranges[i].base_address <= previous_end)
            {
                end = ranges[i].base_address + ranges[i].number_of_bytes;
                if (end > previous_end)
                    ranges[merged - 1].number_of_bytes = end - ranges[merged - 1].base_address;
                continue;
            }
        }
        ranges[merged++] = ranges[i];
    }

    /* Match SystemBasicInformation's public size but keep firmware boundaries and holes. */
    remaining = params->target_bytes;
    for (i = 0; i < merged && remaining; ++i)
    {
        ranges[output] = ranges[i];
        if (ranges[output].number_of_bytes > remaining)
            ranges[output].number_of_bytes = remaining;
        remaining -= ranges[output].number_of_bytes;
        ++output;
    }
    if (remaining)
    {
        free( ranges );
        return STATUS_NOT_SUPPORTED;
    }

    params->count = output;
    if (!params->ranges || params->capacity < output)
        status = STATUS_BUFFER_TOO_SMALL;
    else
        memcpy( params->ranges, ranges, output * sizeof(*ranges) );
    free( ranges );
    return status;
}

#endif

/* This function has been derived by reversing ntoskrnl.exe using Ghidra. */
static NTSTATUS nmi_physical_memory_ranges( void *args )
{
#if defined(__linux__)
    return collect_physical_memory_ranges( args );
#else
    return STATUS_NOT_SUPPORTED;
#endif
}

const unixlib_entry_t __wine_unix_call_funcs[] =
{
    nmi_register, nmi_request, nmi_query, nmi_cancel, nmi_retire, nmi_complete,
    nmi_protect_sender, nmi_physical_memory_ranges
};
