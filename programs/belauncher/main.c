#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <stdlib.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <winsvc.h>
#include <tlhelp32.h>

#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(belauncher);

static BOOL copy_be_file( const WCHAR *src, const WCHAR *dst )
{
    WIN32_FILE_ATTRIBUTE_DATA sattr, dattr;

    if (GetFileAttributesExW( src, GetFileExInfoStandard, &sattr ) &&
        GetFileAttributesExW( dst, GetFileExInfoStandard, &dattr ) &&
        sattr.nFileSizeLow == dattr.nFileSizeLow && sattr.nFileSizeHigh == dattr.nFileSizeHigh &&
        sattr.ftLastWriteTime.dwLowDateTime == dattr.ftLastWriteTime.dwLowDateTime &&
        sattr.ftLastWriteTime.dwHighDateTime == dattr.ftLastWriteTime.dwHighDateTime)
        return TRUE;
    if (!CopyFileW( src, dst, FALSE ))
    {
        WINE_WARN( "CopyFileW %s -> %s failed: %lu\n", wine_dbgstr_w(src), wine_dbgstr_w(dst), GetLastError() );
        return FALSE;
    }
    return TRUE;
}

static void append_path( WCHAR *dst, const WCHAR *base, const WCHAR *leaf )
{
    wcscpy( dst, base );
    if (dst[0] && dst[wcslen( dst ) - 1] != '\\') wcscat( dst, L"\\" );
    wcscat( dst, leaf );
}

static BOOL install_and_start_be_service( const WCHAR *game_dir, const char *game_id, int silent_install )
{
    WCHAR progfiles[MAX_PATH], dest_dir[MAX_PATH], src[MAX_PATH], dest[MAX_PATH], game_leaf[64];
    WCHAR dest2[MAX_PATH];
    SC_HANDLE scm = NULL, svc = NULL;
    SERVICE_STATUS status;
    DWORD err, i;
    BOOL ok = FALSE;

    if (!silent_install) return TRUE;

    if (!GetEnvironmentVariableW( L"ProgramFiles(x86)", progfiles, ARRAY_SIZE(progfiles) ) &&
        !GetEnvironmentVariableW( L"ProgramFiles", progfiles, ARRAY_SIZE(progfiles) ))
        wcscpy( progfiles, L"C:\\Program Files" );
    append_path( dest_dir, progfiles, L"Common Files\\BattlEye" );
    CreateDirectoryW( dest_dir, NULL );

    append_path( src, game_dir, L"BattlEye\\BEService_x64.exe" );
    append_path( dest, dest_dir, L"BEService.exe" );
    if (!copy_be_file( src, dest )) return FALSE;

    if (game_id && game_id[0])
    {
        WCHAR game_idW[32];
        wcscpy( game_leaf, L"BEService_" );
        if (MultiByteToWideChar( CP_ACP, 0, game_id, -1, game_idW, ARRAY_SIZE(game_idW) ))
        {
            wcscat( game_leaf, game_idW );
            wcscat( game_leaf, L".exe" );
            append_path( dest2, dest_dir, game_leaf );
            copy_be_file( src, dest2 );
        }
    }

    scm = OpenSCManagerW( NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE );
    if (!scm)
    {
        WINE_WARN( "OpenSCManagerW failed: %lu\n", GetLastError() );
        return FALSE;
    }
    svc = OpenServiceW( scm, L"BEService", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_CHANGE_CONFIG );
    if (!svc && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
    {
        WINE_TRACE( "Creating BEService service for %s\n", wine_dbgstr_w(dest) );
        svc = CreateServiceW( scm, L"BEService", L"BattlEye Service", SERVICE_ALL_ACCESS,
                              SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                              dest, NULL, NULL, NULL, L"LocalSystem", NULL );
    }
    if (!svc)
    {
        WINE_WARN( "OpenServiceW/CreateServiceW BEService failed: %lu\n", GetLastError() );
        goto done;
    }
    ChangeServiceConfigW( svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                          dest, NULL, NULL, NULL, L"LocalSystem", NULL, L"BattlEye Service" );
    if (!QueryServiceStatus( svc, &status ))
    {
        WINE_WARN( "QueryServiceStatus BEService failed: %lu\n", GetLastError() );
        goto done;
    }
    if (status.dwCurrentState != SERVICE_RUNNING)
    {
        if (status.dwCurrentState == SERVICE_STOP_PENDING)
        {
            for (i = 0; i < 200; i++)
            {
                Sleep( 50 );
                if (!QueryServiceStatus( svc, &status )) break;
                if (status.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
        if (!StartServiceW( svc, 0, NULL ))
        {
            err = GetLastError();
            if (err != ERROR_SERVICE_ALREADY_RUNNING)
            {
                WINE_WARN( "StartServiceW BEService failed: %lu\n", err );
                goto done;
            }
        }
        for (i = 0; i < 600; i++)
        {
            if (!QueryServiceStatus( svc, &status ))
            {
                WINE_WARN( "QueryServiceStatus BEService failed: %lu\n", GetLastError() );
                goto done;
            }
            if (status.dwCurrentState == SERVICE_RUNNING) break;
            if (status.dwCurrentState == SERVICE_STOPPED)
            {
                WINE_WARN( "BEService stopped during start: %lu\n", status.dwWin32ExitCode );
                goto done;
            }
            Sleep( 50 );
        }
    }
    if (status.dwCurrentState == SERVICE_RUNNING)
    {
        WINE_TRACE( "BEService is running\n" );
        ok = TRUE;
    }
done:
    if (svc) CloseServiceHandle( svc );
    if (scm) CloseServiceHandle( scm );
    return ok;
}

static HANDLE be_service_handshake( const WCHAR *game_dir, const char *game_id,
                                     const WCHAR *game_exe, int base_port )
{
    static const WCHAR pipe_name[] = L"\\\\.\\pipe\\BattlEye";
    WCHAR game_idW[64], service_path[MAX_PATH];
    unsigned char *buf, *p, ack[1024];
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD i, written, bytes_read = 0, avail = 0, pid = GetCurrentProcessId();
    WORD port = (WORD)base_port;
    int game_id_len, game_exe_len;

    if (!game_id || !game_id[0] || !game_exe || !*game_exe) return INVALID_HANDLE_VALUE;
    game_id_len = MultiByteToWideChar( CP_ACP, 0, game_id, -1, game_idW, ARRAY_SIZE(game_idW) );
    if (!game_id_len) return INVALID_HANDLE_VALUE;
    --game_id_len;
    if (game_id_len > 255) game_id_len = 255;
    game_exe_len = wcslen( game_exe );
    if (game_exe_len > 255) game_exe_len = 255;
    append_path( service_path, game_dir, L"BattlEye\\BEService_x64.exe" );

    for (i = 0; i < 100; i++)
    {
        pipe = CreateFileW( pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                            OPEN_EXISTING, 0, NULL );
        if (pipe != INVALID_HANDLE_VALUE) break;
        Sleep( 100 );
    }
    if (pipe == INVALID_HANDLE_VALUE)
    {
        WINE_WARN( "Could not open \\\\.\\pipe\\BattlEye: %lu\n", GetLastError() );
        return INVALID_HANDLE_VALUE;
    }

    if (!(buf = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, 4096 )))
    {
        CloseHandle( pipe );
        return INVALID_HANDLE_VALUE;
    }
    p = buf;
    *p++ = 0; /* INIT_SERVICE */
    *p++ = (unsigned char)game_id_len;
    memcpy( p, game_idW, game_id_len * sizeof(WCHAR) );
    p += game_id_len * sizeof(WCHAR);
    memcpy( p, &port, sizeof(port) );
    p += sizeof(port);
    memcpy( p, &pid, sizeof(pid) );
    p += sizeof(pid);
    *p++ = (unsigned char)game_exe_len;
    memcpy( p, game_exe, game_exe_len * sizeof(WCHAR) );
    p += game_exe_len * sizeof(WCHAR);
    memcpy( p, service_path, (wcslen( service_path ) + 1) * sizeof(WCHAR) );
    p += (wcslen( service_path ) + 1) * sizeof(WCHAR);

    if (!WriteFile( pipe, buf, p - buf, &written, NULL ) || written != p - buf)
    {
        WINE_WARN( "BEService INIT_SERVICE write failed: %lu\n", GetLastError() );
        HeapFree( GetProcessHeap(), 0, buf );
        CloseHandle( pipe );
        return INVALID_HANDLE_VALUE;
    }
    WINE_TRACE( "Sent BEService INIT_SERVICE (%u bytes, port %u, pid %lu)\n",
                (unsigned)(p - buf), port, pid );
    HeapFree( GetProcessHeap(), 0, buf );

    for (i = 0; i < 200; i++)
    {
        if (PeekNamedPipe( pipe, NULL, 0, NULL, &avail, NULL ) && avail) break;
        Sleep( 20 );
    }
    if (avail && ReadFile( pipe, ack, 1, &bytes_read, NULL ))
        WINE_TRACE( "BEService acknowledged INIT_SERVICE (%lu bytes, first %02x)\n",
                    bytes_read, bytes_read ? ack[0] : 0 );
    else
        WINE_WARN( "BEService did not acknowledge INIT_SERVICE\n" );

    return pipe;
}

static DWORD find_game_child( DWORD parent )
{
    HANDLE snap = CreateToolhelp32Snapshot( TH32CS_SNAPPROCESS, 0 );
    PROCESSENTRY32W pe;
    DWORD child = 0;

    if (snap == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW( snap, &pe ))
    {
        do
        {
            if (pe.th32ParentProcessID == parent && !_wcsicmp( pe.szExeFile, L"TslGame.exe" ))
                child = pe.th32ProcessID;
        } while (Process32NextW( snap, &pe ));
    }
    CloseHandle( snap );
    return child;
}

static BOOL be_service_notify_game( HANDLE pipe, DWORD pid )
{
    unsigned char packet[5];
    DWORD written;

    if (pipe == INVALID_HANDLE_VALUE) return FALSE;
    packet[0] = 3; /* NOTIFY_GAME_PROCESS */
    memcpy( packet + 1, &pid, sizeof(pid) );
    if (!WriteFile( pipe, packet, sizeof(packet), &written, NULL ) || written != sizeof(packet))
    {
        WINE_WARN( "BEService NOTIFY_GAME_PROCESS write failed: %lu\n", GetLastError() );
        return FALSE;
    }
    WINE_TRACE( "Sent BEService NOTIFY_GAME_PROCESS for pid %lu\n", pid );
    return TRUE;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrevInst, LPWSTR cmdline, int cmdshow)
{
    char *configs, *config, *arch_32_exe = NULL, *arch_64_exe = NULL, *game_exe = NULL, *be_arg = NULL, *game_id = NULL, *silent_install_str = NULL, *base_port_str = NULL;
    WCHAR orig_path[MAX_PATH], path[MAX_PATH], *p, config_path[MAX_PATH], game_exeW[MAX_PATH], **argvW;
    LARGE_INTEGER launcher_cfg_size;
    unsigned char battleye_status;
    int game_exe_len, arg_len, path_len, base_port = 0;
    PROCESS_INFORMATION pi;
    HANDLE launcher_cfg, be_pipe = INVALID_HANDLE_VALUE;
    LPWSTR launch_cmd;
    STARTUPINFOW si = { sizeof(si) };
    HANDLE orig_launcher_process = NULL;
    int i, argc;
    DWORD size;
    BOOL wow64;

    battleye_status = 0x3; /* Starting */
    _write(1, &battleye_status, 1);

    *path = 0;
    *orig_path = 0;
    if ((size = GetEnvironmentVariableW(L"PROTON_ORIG_LAUNCHER_NAME", orig_path, ARRAY_SIZE(orig_path)))
            && size <= ARRAY_SIZE(orig_path))
    {
        wcscpy(path, orig_path);
        WINE_TRACE("PROTON_ORIG_LAUNCHER_NAME %s.\n", wine_dbgstr_w(path));

        for (p = path + wcslen(path); p != path; --p)
            if (*p == '\\') break;
        if (*p == '\\')
            ++p;
        *p = 0;
    }

    wcscpy(config_path, path);
    wcscat(config_path, L"Battleye\\BELauncher.ini");
    launcher_cfg = CreateFileW(config_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (launcher_cfg == INVALID_HANDLE_VALUE)
    {
        *path = 0;
        launcher_cfg = CreateFileW(L"Battleye\\BELauncher.ini", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (launcher_cfg == INVALID_HANDLE_VALUE)
    {
        WINE_ERR("BELauncher.ini not found.\n");
        goto start_failed;
    }

    if(!GetFileSizeEx(launcher_cfg, &launcher_cfg_size) || launcher_cfg_size.u.HighPart)
    {
        CloseHandle(launcher_cfg);
        goto start_failed;
    }

    configs = HeapAlloc( GetProcessHeap(), 0, launcher_cfg_size.u.LowPart);

    if (!ReadFile(launcher_cfg, configs, launcher_cfg_size.u.LowPart, &size, NULL) || size != launcher_cfg_size.u.LowPart)
    {
        CloseHandle(launcher_cfg);
        HeapFree( GetProcessHeap(), 0, configs );
        goto start_failed;
    }

    CloseHandle(launcher_cfg);

    config = configs;
    do
    {
        if (!strncmp(config, "32BitExe=", 9))
            arch_32_exe = config + 9;

        if (!strncmp(config, "64BitExe=", 9))
            arch_64_exe = config + 9;

        if (!strncmp(config, "BEArg=", 6))
            be_arg = config + 6;

        if (!strncmp(config, "GameID=", 7))
            game_id = config + 7;

        if (!strncmp(config, "SilentInstall=", 14))
            silent_install_str = config + 14;

        if (!strncmp(config, "BasePort=", 9))
            base_port_str = config + 9;
    }
    while ((config = strchr(config, '\n')) && *(config++));

    if (game_id)
    {
        if (strchr(game_id, '\r')) *(strchr(game_id, '\r')) = 0;
        if (strchr(game_id, '\n')) *(strchr(game_id, '\n')) = 0;
    }
    if (silent_install_str)
    {
        if (strchr(silent_install_str, '\r')) *(strchr(silent_install_str, '\r')) = 0;
        if (strchr(silent_install_str, '\n')) *(strchr(silent_install_str, '\n')) = 0;
    }
    if (base_port_str)
    {
        if (strchr(base_port_str, '\r')) *(strchr(base_port_str, '\r')) = 0;
        if (strchr(base_port_str, '\n')) *(strchr(base_port_str, '\n')) = 0;
        base_port = atoi( base_port_str );
    }

    *game_exeW = 0;
    game_exe_len = 0;

    WINE_TRACE("cmdline %s.\n", wine_dbgstr_w(cmdline));
    if ((argvW = CommandLineToArgvW(cmdline, &argc)))
    {
        if (argc && iswdigit(argvW[0][0]) && _wtoi(argvW[0]) == 4)
        {
            WINE_TRACE("uninstall cmd, exiting.\n");
            return 0;
        }
        if (argc && iswdigit(argvW[0][0]) && _wtoi(argvW[0]) == 1)
        {
            WINE_ERR("install cmd, exiting.\n");
            return 0;
        }

        for (i = 0; i < argc; ++i)
        {
            if (!wcscmp(argvW[i], L"-exe") && i < argc - 1)
            {
                wcscpy(game_exeW, argvW[i + 1]);
                game_exe_len = wcslen(game_exeW);
                break;
            }
        }
    }

    if (!*game_exeW)
    {
        if (arch_64_exe && (sizeof(void *) == 8 || (IsWow64Process(GetCurrentProcess(), &wow64) && wow64)))
            game_exe = arch_64_exe;
        else if (arch_32_exe)
            game_exe = arch_32_exe;
        else
        {
            HeapFree( GetProcessHeap(), 0, configs );
            WINE_ERR("Failed to find game executable name from BattlEye config.\n");
            goto start_failed;
        }

        if (strchr(game_exe, '\r'))
            *(strchr(game_exe, '\r')) = 0;
        if (strchr(game_exe, '\n'))
            *(strchr(game_exe, '\n')) = 0;
        game_exe_len = MultiByteToWideChar(CP_ACP, 0, game_exe, -1, game_exeW, ARRAY_SIZE(game_exeW));
        if (!game_exe_len)
        {
            WINE_ERR("Failed to convert game_exe %s.\n", wine_dbgstr_a(game_exe));
            goto start_failed;
        }
        --game_exe_len;
    }

    if (!be_arg) arg_len = 0;
    else
    {
        if (strchr(be_arg, '\r'))
            *(strchr(be_arg, '\r')) = 0;
        if (strchr(be_arg, '\n'))
            *(strchr(be_arg, '\n')) = 0;
        arg_len = MultiByteToWideChar(CP_ACP, 0, be_arg, -1, NULL, 0) - 1;
    }

    if (!*path)
    {
        GetCurrentDirectoryW( ARRAY_SIZE(path), path );
        if (path[0] && path[wcslen(path) - 1] != '\\') wcscat( path, L"\\" );
    }
    if (!install_and_start_be_service( path, game_id, silent_install_str ? atoi( silent_install_str ) : 0 ))
        WINE_WARN( "Could not ensure BattlEye service is running\n" );
    else
        be_pipe = be_service_handshake( path, game_id, game_exeW, base_port );

    if (*orig_path)
    {
        WINE_TRACE("Launching original launcher %s.\n", debugstr_w(orig_path));
        if (!CreateProcessW(orig_path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi))
        {
            DWORD err = GetLastError();

            WINE_ERR("CreateProcessW failed for original launcher %s, err %lu.\n", debugstr_w(orig_path), err);
            return err;
        }
        CloseHandle(pi.hThread);
        orig_launcher_process = pi.hProcess;
    }

    WINE_TRACE("Launching game executable %s for BattlEye.\n", game_exe);
    battleye_status = 0x9; /* Launching Game */
    _write(1, &battleye_status, 1);

    if (PathIsRelativeW(game_exeW))
        path_len = wcslen(path);
    else
        path_len = 0;

    launch_cmd = HeapAlloc(GetProcessHeap(), 0, (path_len + game_exe_len + 1 + wcslen(cmdline) + 1 + arg_len + 1) * sizeof(WCHAR));

    memcpy(launch_cmd, path, path_len * sizeof(*path));

    memcpy(launch_cmd + path_len, game_exeW, game_exe_len * sizeof(*launch_cmd));
    launch_cmd[path_len + game_exe_len] = ' ';

    wcscpy(launch_cmd + path_len + game_exe_len + 1, cmdline);
    launch_cmd[path_len + game_exe_len + 1 + wcslen(cmdline)] = ' ';

    if (!MultiByteToWideChar(CP_ACP, 0, be_arg, -1, launch_cmd + path_len + game_exe_len + 1 + wcslen(cmdline) + 1, arg_len + 1))
        launch_cmd[path_len + game_exe_len + 1 + wcslen(cmdline)] = 0;

    WINE_TRACE("game_exe %s.\n", wine_dbgstr_w(game_exeW));
    WINE_TRACE("path %s, be_arg %s.\n", wine_dbgstr_w(path), wine_dbgstr_a(be_arg));
    WINE_TRACE("launch_cmd %s.\n", wine_dbgstr_w(launch_cmd));

    if (!CreateProcessW(NULL, launch_cmd, NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi))
    {
        DWORD err = GetLastError();

        WINE_ERR("CreateProcessW failed, error %lu.\n", err);
        if (orig_launcher_process)
            TerminateProcess(orig_launcher_process, err);
        battleye_status = 0xA; /* Launch Failed */
        _write(1, &battleye_status, 1);
        return err;
    }
    HeapFree( GetProcessHeap(), 0, launch_cmd );
    CloseHandle(pi.hThread);
    if (be_pipe != INVALID_HANDLE_VALUE)
    {
        DWORD game_pid = pi.dwProcessId, child;
        Sleep( 2000 );
        if ((child = find_game_child( game_pid )))
        {
            WINE_TRACE( "Using child game process %lu instead of %lu.\n", child, game_pid );
            game_pid = child;
        }
        be_service_notify_game( be_pipe, game_pid );
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hProcess);
    if (be_pipe != INVALID_HANDLE_VALUE) CloseHandle( be_pipe );

    if (orig_launcher_process)
        TerminateProcess(orig_launcher_process, 0);
    return 0;

start_failed:
    WINE_ERR("Failed.\n");
    battleye_status = 0x4; /* Start Failed */
    _write(1, &battleye_status, 1);
    return 0;
}
