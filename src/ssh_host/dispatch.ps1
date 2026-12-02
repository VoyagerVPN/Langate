$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$product = $env:UPLINK_SERVICE_PRODUCT
$binary = $env:UPLINK_SERVICE_BINARY
$approvals = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("Software\$product\SSH approvals")
if (!$approvals) { return }
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
foreach ($id in $approvals.GetValueNames()) {
    if ($id -cnotmatch '^[a-f0-9]{64}$') { continue }
    $record = [Text.Encoding]::UTF8.GetString($approvals.GetValue($id)) | ConvertFrom-Json
    if ($record.sid -cnotmatch '^S-1-(?:5-21|12-1)(?:-[0-9]+){4}$') { continue }
    $requests = [Microsoft.Win32.Registry]::Users.OpenSubKey("$($record.sid)\Software\$product\SSH resume")
    if (!$requests) { continue }
    try {
        $stamp = $requests.GetValue($id)
        if ($stamp -isnot [long]) { continue }
        $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $stamp
        if ($age -lt 0 -or $age -gt 30) { continue }
    } finally { $requests.Dispose() }

    # Учётная запись берётся из разрешения в HKLM. Клиент передаёт только сигнал о восстановлении.
    $task = $scheduler.NewTask(0)
    $task.RegistrationInfo.Description = "$product SSH — restore an approved connection"
    $task.Principal.UserId = $record.sid
    $task.Principal.LogonType = 3
    $task.Principal.RunLevel = 1
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $task.Settings.ExecutionTimeLimit = 'PT0S'
    $action = $task.Actions.Create(0)
    $action.Path = $binary
    $action.WorkingDirectory = [IO.Path]::GetDirectoryName($binary)
    $action.Arguments = "--restore-approved-ssh $id"
    $name = "$product SSH " + [guid]::NewGuid().ToString('N')
    $registered = $folder.RegisterTaskDefinition($name, $task, 2, $record.sid, $null, 3, 'D:P(A;;GA;;;SY)(A;;GA;;;BA)')
    try {
        $run = $registered.Run($null)
        $deadline = [DateTime]::UtcNow.AddSeconds(5)
        while ($run.State -eq 2 -and [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 100
            $run.Refresh()
        }
    } finally { $folder.DeleteTask($name, 0) }
}
