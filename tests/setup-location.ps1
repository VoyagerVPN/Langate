param([Parameter(Mandatory)][string]$Setup, [ValidatePattern('^Langate-QA-[a-z0-9]+$')][string]$Product='Langate-QA-serviceverify',
      [string]$PreviousSetup)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Setup).Path
if ([IO.Path]::GetFileName($exe) -ne "$Product-Setup.exe") {throw 'Use a matching QA setup'}
if ($PreviousSetup) {
    $previous=(Resolve-Path -LiteralPath $PreviousSetup).Path
    if ([IO.Path]::GetFileName($previous) -ne "$Product-Setup.exe" -or [version](Get-Item $previous).VersionInfo.FileVersion -ge [version](Get-Item $exe).VersionInfo.FileVersion) {throw 'Use an older setup for the same QA product'}
}
$arp="HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$Product"
$key="HKCU:\Software\$Product\Installer"
if ((Test-Path $arp) -or (Test-Path $key)) {throw 'QA namespace already exists'}
function Invoke-Setup([string]$file,[string]$argsLine) {
    $proc=Start-Process -FilePath $file -ArgumentList $argsLine -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode) {throw "Setup returned $($proc.ExitCode)"}
}
$dir=Join-Path ((Resolve-Path "$PSScriptRoot/../.cache").Path) ('Установка QA '+[guid]::NewGuid())
$bin=Join-Path $env:ProgramFiles "$Product\bin"
$originalPath=[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Environment','Path',$null)
function Assert-CliOnPath {
    $entries=[Environment]::GetEnvironmentVariable('Path','User') -split ';'
    if (@($entries | Where-Object {$_ -eq $bin}).Count -ne 1) {throw 'Expected one installed CLI directory on the user PATH'}
    $oldPath=$env:Path
    Push-Location $env:TEMP
    try {
        $env:Path=([Environment]::GetEnvironmentVariable('Path','Machine') + ';' + ($entries -join ';'))
        $command=(Get-Command langatectl.exe -CommandType Application -All | Where-Object Source -eq (Join-Path $bin 'langatectl.exe'))
        if (!$command) {throw 'Installed CLI is missing'}
        $help=if ((Get-Command langatectl).Source -eq $command.Source) {langatectl --help} else {& $command --help}
        if ($LASTEXITCODE -or !($help -match 'langatectl')) {throw 'CLI help failed outside install directory'}
    } finally {Pop-Location; $env:Path=$oldPath}
}
try {
    if ($PreviousSetup) {
        Invoke-Setup $previous '/S'
        Invoke-Setup $exe '/S /UPLINKUPDATE'
    } else {Invoke-Setup $exe '/S'}
    Assert-CliOnPath
    Invoke-Setup $exe "/S /D=$dir"
    Assert-CliOnPath
    $client=(Get-ItemPropertyValue $key InstallLocation) + '\langate.exe'
    if (!(Test-Path -LiteralPath $client) -or (Split-Path (Split-Path (Split-Path $client))) -ne $dir) {throw 'Custom client missing'}
    Invoke-Setup $exe '/S'
    Assert-CliOnPath
    if ((Get-ItemPropertyValue $key PackageRoot) -ne $dir -or !(Test-Path -LiteralPath $client)) {throw 'Update lost custom location'}
    if ((Get-ItemPropertyValue "HKLM:\SYSTEM\CurrentControlSet\Services\$($Product)Network" ImagePath) -notlike ('"'+$env:ProgramFiles+'\*')) {throw 'Service outside protected directory'}
    [IO.File]::WriteAllText((Join-Path $dir 'user-file.txt'),'keep')
} finally {
    if (Test-Path $arp) {
        $machine=Get-ItemPropertyValue $arp InstallLocation
        $un=Join-Path ((Resolve-Path "$PSScriptRoot/../.cache").Path) "$Product-location-un.exe"
        Copy-Item -LiteralPath (Join-Path $machine 'Uninstall.exe') -Destination $un -Force
        try {Invoke-Setup $un "/S _?=$machine"} finally {Remove-Item -LiteralPath $un}
    }
}
if (([Environment]::GetEnvironmentVariable('Path','User') -split ';') -contains $bin -or (Test-Path -LiteralPath (Join-Path $bin 'langatectl.exe'))) {throw 'Uninstall left the CLI registration behind'}
if ([Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Environment','Path',$null) -cne $originalPath) {throw 'Uninstall changed unrelated PATH entries'}
if ((Test-Path -LiteralPath $client) -or (Test-Path $key) -or ((Get-Content -LiteralPath (Join-Path $dir 'user-file.txt')) -ne 'keep')) {throw 'Uninstall cleanup mismatch'}
Remove-Item -LiteralPath (Join-Path $dir 'user-file.txt')
[IO.Directory]::Delete($dir)
'Custom client location, remembered silent reinstall, protected service and cleanup passed.'
