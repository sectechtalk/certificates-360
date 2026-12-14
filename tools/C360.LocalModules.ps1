# Load PowerShell modules from folders on this computer before any OneDrive folder.
# When Documents is in OneDrive, the user's modules can be online-only files. If OneDrive (Files On-Demand) is not
# running, loading them fails with "The cloud file provider is not running", and a 3 AM task stops before it writes a
# reason. tools/Set-C360HiddenTasks.ps1 -Apply installs the modules c360 tasks need for all users
# (C:\Program Files\PowerShell\Modules); with OneDrive folders moved to the end of the search path, those copies win.
$sep = [IO.Path]::PathSeparator
$c360ModPaths = @($env:PSModulePath -split $sep | Where-Object { $_ })
$env:PSModulePath = (@($c360ModPaths | Where-Object { $_ -notmatch '\\OneDrive[^\\]*\\' }) + @($c360ModPaths | Where-Object { $_ -match '\\OneDrive[^\\]*\\' })) -join $sep
Remove-Variable sep, c360ModPaths
