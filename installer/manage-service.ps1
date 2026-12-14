param([Parameter(Mandatory)][ValidateSet('Install','Remove')][string]$Action,
      [Parameter(Mandatory)][ValidatePattern('^(Langate|Langate-QA-[a-z0-9]+)$')][string]$Product,
      [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{20}$')][string]$Tag)
$ErrorActionPreference='Stop'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$root=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $Product
$network=Join-Path $root 'networks'
$binary=Join-Path $root "packages\$Tag\langate-network-service.exe"
$name=$Product+'Network'
$sshRule="$Product-OpenSSH-$Tag"
$sshRuleGroup="$Product-OpenSSH"
$sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
function Invoke-Control([string[]]$Arguments) {
    & $sc @Arguments | Out-Null
    if ($LASTEXITCODE) { throw "Service control failed ($LASTEXITCODE)" }
}
$service=Get-Service -Name $name -ErrorAction SilentlyContinue
$previous=$null
$running=$false
if ($service) {
    $previous=(Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name").ImagePath
    $pattern='^"'+[regex]::Escape($root+'\packages\')+'[0-9A-F]{20}\\langate-network-service\.exe"$'
    if ($previous -notmatch $pattern) { throw 'Service name belongs to another installation' }
    $running=$service.Status -ne 'Stopped'
    if ($running) {
        $service.Stop()
        $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
    $service.Dispose()
}
$legacyName='UplinkNetwork'
$legacyFound=$false
$legacyRunning=$false
if ($Action -eq 'Install' -and $Product -eq 'Langate') {
    $legacyService=Get-Service -Name $legacyName -ErrorAction SilentlyContinue
    if ($legacyService) {
        try {
            $legacyImage=(Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$legacyName").ImagePath
            $legacyPattern='^"'+[regex]::Escape((Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Uplink\packages\'))+'[0-9A-F]{20}\\uplink-network-service\.exe"$'
            if ($legacyImage -match $legacyPattern) {
                $legacyFound=$true
                $legacyRunning=$legacyService.Status -ne 'Stopped'
                if ($legacyRunning) {
                    $legacyService.Stop()
                    $legacyService.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
                }
                $running=$running -or $legacyRunning
            }
        } finally {
            $legacyService.Dispose()
        }
    }
}
function Clear-TunnelAdapter([string[]]$Names) {
    if ($Product -ne 'Langate') { return }
    $pnputil=Join-Path ([Environment]::SystemDirectory) 'pnputil.exe'
    try {
        foreach ($device in Get-PnpDevice -Class Net -ErrorAction SilentlyContinue) {
            if ($device.InstanceId -like 'SWD\WINTUN\*' -and $Names -contains $device.FriendlyName) {
                & $pnputil /remove-device $device.InstanceId | Out-Null
            }
        }
    } catch {}
}
if ($Action -eq 'Remove') {
    if ($previous) { Invoke-Control @('delete',$name) }
    Clear-TunnelAdapter @('Langate Tunnel')
    Get-NetFirewallRule -Group $sshRuleGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $active=Join-Path $network 'active'
    foreach ($path in $root,$network,$active) {
        $dir=Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($dir -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected redirected service directory' }
    }
    if ([IO.Directory]::Exists($active)) {
        foreach ($file in Get-ChildItem -LiteralPath $active -File -Force) {
            if ($file.Name -cmatch '^[0-9a-f]{32}\.toml$') { [IO.File]::Delete($file.FullName) }
        }
        if (!(Get-ChildItem -LiteralPath $active -Force)) { [IO.Directory]::Delete($active) }
    }
    return
}
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Network service binary is missing' }
New-Item -ItemType Directory -Force $network | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $network '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'Could not protect the network configuration' }
$verb=if ($previous) { 'config' } else { 'create' }
function Set-Binary([string]$Verb,[string]$Path) {
    $image='"'+$Path+'"'
    if ($Verb -eq 'create') {
        New-Service -Name $name -BinaryPathName $image -StartupType Manual -DisplayName 'Langate Network Service' | Out-Null
    } else {
        $item=Get-CimInstance Win32_Service -Filter "Name='$name'"
        $result=Invoke-CimMethod -InputObject $item -MethodName Change -Arguments @{PathName=$image;StartMode='Manual'}
        if ($result.ReturnValue -ne 0) { throw "Could not update the service ($($result.ReturnValue))" }
    }
}
$newSshRule=$false
try {
    Set-Binary $verb $binary
    $registered=(Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name").ImagePath
    if ($registered -cne ('"'+$binary+'"')) { throw 'Unexpected registered service executable' }
    Invoke-Control @('sdset',$name,'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPWPCR;;;BU)')
    $openssh=Join-Path $root "packages\$Tag\openssh\sshd.exe"
    if (!(Test-Path -LiteralPath $openssh -PathType Leaf)) { throw 'Packaged OpenSSH is missing' }
    if (!(Get-NetFirewallRule -Name $sshRule -ErrorAction SilentlyContinue)) {
        $parameters = @{
            Name=$sshRule; Group=$sshRuleGroup; DisplayName="$Product SSH"
            Direction='Inbound'; Action='Allow'; Protocol='TCP'; Program=$openssh
            LocalAddress='10.0.0.0/8'; RemoteAddress='10.0.0.0/8'; EdgeTraversalPolicy='Block'
        }
        New-NetFirewallRule @parameters | Out-Null
        $newSshRule=$true
    }
    $staleTunnels=if ($legacyFound) { @('Langate Tunnel','Uplink Tunnel') } else { @('Langate Tunnel') }
    Clear-TunnelAdapter $staleTunnels
    if ($running) { Start-Service -Name $name }
} catch {
    if ($newSshRule) { Get-NetFirewallRule -Name $sshRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
    if ($previous) {
        Set-Binary 'config' $previous.Trim('"')
        if ($running) { Start-Service -Name $name }
    } elseif (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        Invoke-Control @('delete',$name)
    }
    if ($legacyFound -and $legacyRunning -and (Get-Service -Name $legacyName -ErrorAction SilentlyContinue)) {
        Start-Service -Name $legacyName
    }
    throw
}
Get-NetFirewallRule -Group $sshRuleGroup -ErrorAction SilentlyContinue |
    Where-Object Name -CNE $sshRule | Remove-NetFirewallRule
if ($legacyFound) {
    Invoke-Control @('delete',$legacyName)
    Get-NetFirewallRule -Group 'Uplink-OpenSSH' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
