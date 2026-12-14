# Scheduled task actions that never flash a console window on the desktop.
# A task that starts pwsh.exe directly in the signed-in session gets a console window first; -WindowStyle Hidden only
# hides it after PowerShell has started, so a window blinks on every run. conhost.exe --headless gives pwsh its
# console without ever showing a window (Windows 10 1809 / Server 2019 and later). Used by every c360 task that runs as
# the signed-in user; tools/Set-C360HiddenTasks.ps1 switches tasks that are already registered.
$script:C360Conhost = "$env:SystemRoot\System32\conhost.exe"

function Get-C360HiddenArgument([string]$Execute, [string]$Argument) {
    # The argument line for conhost.exe that runs $Execute $Argument with no window.
    "--headless `"$Execute`" $Argument".TrimEnd()
}

function New-C360TaskAction {
    param([Parameter(Mandatory)][string]$Execute, [string]$Argument = '', [string]$WorkingDirectory)
    $p = @{ Execute = $script:C360Conhost; Argument = (Get-C360HiddenArgument $Execute $Argument) }
    if ($WorkingDirectory) { $p.WorkingDirectory = $WorkingDirectory }
    New-ScheduledTaskAction @p
}

function Test-C360HiddenAction($Action) {
    # True when the action already starts through conhost.exe --headless.
    ("$($Action.Execute)" -match '(^|\\)conhost(\.exe)?"?$') -and ("$($Action.Arguments)" -match '^\s*--headless\b')
}
