/*
 * Software restriction policy checks.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

#include <stdarg.h>

#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
#include "wine/debug.h"

#ifdef __x86_64__

WINE_DEFAULT_DEBUG_CHANNEL(safer);

/* This function has been derived by reversing kernel32.dll using Ghidra. */
static BOOL missing_key( NTSTATUS status )
{
    return status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND;
}

/* This function has been derived by reversing kernel32.dll using Ghidra. */
static NTSTATUS open_policy_key( HANDLE root, const WCHAR *path, HANDLE *key )
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;

    RtlInitUnicodeString( &name, path );
    InitializeObjectAttributes( &attr, &name, OBJ_CASE_INSENSITIVE, root, NULL );
    return NtOpenKey( key, KEY_QUERY_VALUE, &attr );
}

/* Only a missing value or a zero DWORD means policy is disabled. */
/* This function has been derived by reversing kernel32.dll using Ghidra. */
static NTSTATUS check_disabled_value( HANDLE key, const WCHAR *value )
{
    struct
    {
        ULONG title_index, type, data_length;
        DWORD data;
    } info = {0};
    UNICODE_STRING name;
    NTSTATUS status;
    ULONG size;

    RtlInitUnicodeString( &name, value );
    status = NtQueryValueKey( key, &name, KeyValuePartialInformation, &info, sizeof(info), &size );
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) return STATUS_SUCCESS;
    if (status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL) return STATUS_NOT_IMPLEMENTED;
    if (status) return status;
    if (size != sizeof(info) || info.type != REG_DWORD || info.data_length != sizeof(DWORD) || info.data)
        return STATUS_NOT_IMPLEMENTED;
    return STATUS_SUCCESS;
}

/* This function has been derived by reversing kernel32.dll using Ghidra. */
static NTSTATUS check_disabled_policy( HANDLE root, const WCHAR *path, BOOL machine )
{
    HANDLE key;
    NTSTATUS status;

    status = open_policy_key( root, path, &key );
    if (missing_key( status )) return STATUS_SUCCESS;
    if (status) return status;
    status = check_disabled_value( key, L"TransparentEnabled" );
    if (!status && machine) status = check_disabled_value( key, L"AuthenticodeEnabled" );
    NtClose( key );
    return status;
}

/* This function has been derived by reversing kernel32.dll using Ghidra. */
static NTSTATUS check_safer_policy(void)
{
    static const WCHAR machine_path[] = L"\\Registry\\Machine\\Software\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers";
    static const WCHAR user_path[] = L"Software\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers";
    static const WCHAR safe_boot_path[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\SafeBoot\\Option";
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    HANDLE key, token;
    NTSTATUS status;

    /* Impersonation and package rules need the real Safer evaluator. */
    status = NtOpenThreadToken( GetCurrentThread(), TOKEN_QUERY, TRUE, &token );
    if (!status)
    {
        NtClose( token );
        return STATUS_NOT_IMPLEMENTED;
    }
    if (status != STATUS_NO_TOKEN) return status;

    status = open_policy_key( NULL, safe_boot_path, &key );
    if (!status)
    {
        NtClose( key );
        return STATUS_NOT_IMPLEMENTED;
    }
    if (!missing_key( status )) return status;

    if ((status = check_disabled_policy( NULL, machine_path, TRUE ))) return status;

    /* Open the current user's hive directly; HKCU may be stale under impersonation. */
    if ((status = RtlFormatCurrentUserKeyPath( &name ))) return status;
    InitializeObjectAttributes( &attr, &name, OBJ_CASE_INSENSITIVE, NULL, NULL );
    status = NtOpenKey( &key, KEY_QUERY_VALUE, &attr );
    RtlFreeUnicodeString( &name );
    if (status) return status;
    status = check_disabled_policy( key, user_path, FALSE );
    NtClose( key );
    return status;
}

/***********************************************************************
 *           BasepCheckWinSaferRestrictions   (KERNEL32.@)
 *
 * Reject a NULL or empty application path before checking policy.
 * Configured policy evaluation is not implemented yet; fail rather than
 * let the application through advapi32's placeholder Safer implementation.
 */
/* This function has been derived by reversing kernel32.dll using Ghidra. */
NTSTATUS WINAPI BasepCheckWinSaferRestrictions( HANDLE token, const WCHAR *application,
                                               HANDLE file, const UNICODE_STRING *moniker )
{
    DWORD error = GetLastError();
    NTSTATUS status;

    if (!application || !*application) status = STATUS_INVALID_PARAMETER;
    else status = check_safer_policy();

    TRACE( "token %p, application %p, file %p, moniker %p: status %#lx\n",
           token, application, file, moniker, status );
    SetLastError( error );
    return status;
}

#endif
