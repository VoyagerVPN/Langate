param([Parameter(Mandatory)][string]$Cache)
$ErrorActionPreference = 'Stop'
$version = '10.4.0.0p1-Preview'
$digest = 'B67FF8BECD203502190EC42AC7787C24C2CD3325ED7700485FE7A1C83D2A7957'
$archive = Join-Path $Cache 'OpenSSH-Win64.zip'
New-Item -ItemType Directory -Force $Cache | Out-Null
if (!(Test-Path -LiteralPath $archive)) {
    $download = "$archive.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        Invoke-WebRequest -UseBasicParsing "https://github.com/PowerShell/Win32-OpenSSH/releases/download/$version/OpenSSH-Win64.zip" -OutFile $download
        if ((Get-FileHash -LiteralPath $download).Hash -ne $digest) { throw 'Unexpected OpenSSH archive digest' }
        [IO.File]::Move($download, $archive)
    } finally { if (Test-Path -LiteralPath $download) { [IO.File]::Delete($download) } }
}
if ((Get-FileHash -LiteralPath $archive).Hash -ne $digest) { throw 'Unexpected OpenSSH archive digest' }
. (Join-Path $PSScriptRoot 'package-files.ps1')
$files = @{}
foreach ($file in 'sshd.exe','sshd-auth.exe','sshd-session.exe','ssh-shellhost.exe','ssh.exe','ssh-keygen.exe','libcrypto.dll','moduli','LICENSE.txt','NOTICE.txt') {
    $files["OpenSSH-Win64/$file"] = $file
}
$destination = Join-Path $Cache 'package-input'
Copy-ArchiveFiles $archive $files $destination
$destination
