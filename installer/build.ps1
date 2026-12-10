param(
    [ValidatePattern('^Langate-QA-[a-z0-9]+$')][string]$TestProduct,
    [switch]$TestElevation
)
$ErrorActionPreference='Stop'
if ($TestElevation -and !$TestProduct) {throw 'TestElevation requires an isolated test product'}
$repo=Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    $sdk=Join-Path $repo '.cache/nsis'
    $out=Join-Path $repo '.cache/packages'
    New-Item -Type Directory -Force $sdk,$out | Out-Null
    $compiler=Join-Path $sdk 'nsis-3.13/makensis.exe'
    if (!(Test-Path -LiteralPath $compiler)) {
        $zip=Join-Path $sdk 'nsis-3.13.zip'
        $sha='BA63DFFC4410EE89193E1CB5A41989991BD77C61068DA17E3156D136B7B0B3D8'
        if (!(Test-Path $zip) -or (Get-FileHash $zip).Hash -ne $sha) {
            & "$env:SystemRoot\System32\curl.exe" -fsSL 'https://downloads.sourceforge.net/project/nsis/NSIS%203/3.13/nsis-3.13.zip' -o $zip
            if ($LASTEXITCODE) {throw 'NSIS download failed'}
        }
        if ((Get-FileHash $zip).Hash -ne $sha) {throw 'NSIS archive checksum mismatch'}
        Expand-Archive -LiteralPath $zip -DestinationPath $sdk -Force
    }
    & .\dev.ps1 perf
    if ($LASTEXITCODE) {throw 'Langate build failed'}
    $product=if ($TestProduct) {$TestProduct} else {'Langate'}
    $protocol=if ($TestProduct) {$TestProduct} else {'langate'}
    $version=([regex]::Match((Get-Content Cargo.toml -Raw),'(?m)^version = "(\d+\.\d+\.\d+)"')).Groups[1].Value
    $bin=Join-Path $repo '.cache/target/perf'
    $reader=[IO.BinaryReader]::new([IO.File]::OpenRead((Join-Path $bin 'langate.exe')))
    try {
        $reader.BaseStream.Position=0x3c
        $reader.BaseStream.Position=$reader.ReadUInt32()+4
        if ($reader.ReadUInt16() -ne 0x8664) {throw 'Langate requires an x64 build'}
    } finally {$reader.Dispose()}
    $engine=& (Join-Path $PSScriptRoot 'engine.ps1') -Cache (Join-Path $repo '.cache/easytier-271')
    $openssh=& (Join-Path $PSScriptRoot 'openssh.ps1') -Cache (Join-Path $repo '.cache/openssh-peer-lab')
    $inputs=@("$bin/langate.exe","$bin/langate-window.exe","$bin/langatectl.exe","$bin/langatectl-launcher.exe","$bin/langate-network-service.exe",
        "$engine/langate-engine.exe","$engine/wintun.dll","$engine/Packet.dll","$engine/WinDivert64.sys","$engine/WinDivert.dll","$engine/WinDivert-LICENSE.txt",
        'installer/client-location.ps1','installer/manage-service.ps1','installer/cleanup-user.ps1','installer/run-elevated.ps1','installer/EasyTier-LICENSE.txt','assets/fonts/Inter-LICENSE.txt','installer/langate.nsi')
    $inputs += Get-ChildItem -LiteralPath $openssh -File | Sort-Object Name | Select-Object -ExpandProperty FullName
    $hashes=($inputs | ForEach-Object {(Get-FileHash -LiteralPath $_).Hash}) -join ''
    $alg=[Security.Cryptography.SHA256]::Create()
    try {$tag=([BitConverter]::ToString($alg.ComputeHash([Text.Encoding]::ASCII.GetBytes($hashes)))).Replace('-','').Substring(0,20)} finally {$alg.Dispose()}
    $output=Join-Path $out "$product-Setup.exe"
    $defines=@("/DENGINE=$engine", "/DOPENSSH=$openssh", "/DPRODUCT=$product", "/DPROTOCOL=$protocol", "/DVERSION=$version", "/DTAG=$tag", "/DBIN=$bin", "/DOUTPUT=$output")
    if ($TestElevation) {$defines+='/DQA_ELEVATION'}
    & $compiler '/INPUTCHARSET' 'UTF8' '/V2' @defines (Join-Path $PSScriptRoot 'langate.nsi')
    if ($LASTEXITCODE) {throw 'NSIS build failed'}
    Write-Output $output
} finally {Pop-Location}
