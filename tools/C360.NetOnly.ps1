# Starts a process the way "runas /netonly" does, without anyone having to type the password. The new process
# keeps this computer's local user. Only its NETWORK logons (LDAP, SMB, RPC to a CA) use the given login. This is how a
# Docker host outside the domain reads a CA with a read-only domain account. It is not remoting: nothing runs on the
# other computer. The password goes from the vault's SecureString straight to Windows (CreateProcessWithLogonW,
# LOGON_NETCREDENTIALS_ONLY). It is never a .NET string, never shown, and never written anywhere.
if (-not ('C360.NetOnly' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace C360 {
public static class NetOnly {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessWithLogonW(string user, string domain, IntPtr password, int logonFlags, string app, string cmdLine, int flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out int code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, int code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    const int LOGON_NETCREDENTIALS_ONLY = 2, CREATE_UNICODE_ENVIRONMENT = 0x400, STARTF_USESHOWWINDOW = 1;
    // Returns the exit code, or -1 when the process ran past timeoutMs and was stopped.
    public static int Run(string user, string domain, IntPtr password, string app, string cmdLine, string dir, uint timeoutMs) {
        var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = 0;
        PROCESS_INFORMATION pi;
        if (!CreateProcessWithLogonW(user, domain, password, LOGON_NETCREDENTIALS_ONLY, app, cmdLine, CREATE_UNICODE_ENVIRONMENT, IntPtr.Zero, dir, ref si, out pi))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            if (WaitForSingleObject(pi.hProcess, timeoutMs) != 0) { TerminateProcess(pi.hProcess, 1); return -1; }
            int code; GetExitCodeProcess(pi.hProcess, out code); return code;
        } finally { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    }
}
}
'@
}

function Invoke-C360NetOnly {
    param(
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$WorkingDirectory = (Get-Location).Path,
        [int]$TimeoutMinutes = 40
    )
    $u = $Credential.UserName
    if ($u -match '^([^\\]+)\\(.+)$') { $domain = $Matches[1]; $name = $Matches[2] } else { $domain = $null; $name = $u }   # UPN: no domain
    $quote = { param($a) if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a } }
    $cmdLine = ((@($FilePath) + $ArgumentList) | ForEach-Object { & $quote $_ }) -join ' '
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Credential.Password)
    try { [C360.NetOnly]::Run($name, $domain, $ptr, $FilePath, $cmdLine, $WorkingDirectory, [uint32]($TimeoutMinutes * 60000)) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr) }
}
