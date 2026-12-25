param([Parameter(Mandatory)][string]$Cache, [Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
function Get-Archive([string]$File,[string]$Uri,[string]$Hash) {
    $path=Join-Path $Cache $File
    if (!(Test-Path -LiteralPath $path)) {
        $temp="$path.$([Guid]::NewGuid().ToString('N')).tmp"
        try {
            Invoke-WebRequest -UseBasicParsing $Uri -OutFile $temp
            if ((Get-FileHash -LiteralPath $temp).Hash -ne $Hash) { throw "Invalid checksum for $File" }
            [IO.File]::Move($temp,$path)
        } finally { if (Test-Path -LiteralPath $temp) { [IO.File]::Delete($temp) } }
    }
    if ((Get-FileHash -LiteralPath $path).Hash -ne $Hash) { throw "Invalid checksum for $File" }
    return $path
}
$archive=Get-Archive 'repo.tar.gz' 'https://codeload.github.com/EasyTier/EasyTier/tar.gz/refs/tags/v2.7.1' 'DD0BA6B726A843C3C25D2DCDE4CAC1002738C2246D70D647747C64ADF21FC7B8'
$tools=Get-Archive 'protoc-26.zip' 'https://github.com/protocolbuffers/protobuf/releases/download/v26.0-rc1/protoc-26.0-rc-1-win64.zip' '61D80FDD57B9EA1072625085CBAD085DD00310652EA494B8E38C6B76C9EE0516'
$divert=Get-Archive 'divert-2.2.2.zip' 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
$bin=Split-Path -Parent $Output
. (Join-Path $PSScriptRoot 'package-files.ps1')
Copy-ArchiveFiles $divert @{
    'WinDivert-2.2.2-A/x64/WinDivert.dll'='WinDivert.dll'
    'WinDivert-2.2.2-A/LICENSE'='WinDivert-LICENSE.txt'
} $bin
$source=Join-Path $Cache 'engine-src'
$upstream=Join-Path $source 'EasyTier-2.7.1'
if (!(Test-Path -LiteralPath "$source/.extracted")) {
    New-Item -ItemType Directory -Force $source | Out-Null
    & tar -xzf $archive -C $source
    if ($LASTEXITCODE) { throw 'Cannot extract EasyTier sources' }
    New-Item -ItemType File "$source/.extracted" -Force | Out-Null
}
# Upstream EasyTier 2.7.1 replies to non-Request STUN packets with 0xdeadbeef TID, causing 0x0101 ping-pong.
$responder=Join-Path $upstream 'easytier-core/src/connectivity/stun/responder.rs'
$utf8NoBom=[Text.UTF8Encoding]::new($false)
$responderText=[IO.File]::ReadAllText($responder,$utf8NoBom)
$stunGuardOld='if tid.as_bytes()[0..4] != [0xde, 0xad, 0xbe, 0xef]'
$stunGuardNew='if req_msg.class() != MessageClass::Request || tid.as_bytes()[0..4] != [0xde, 0xad, 0xbe, 0xef]'
if ($responderText.Contains($stunGuardOld)) {
    [IO.File]::WriteAllText($responder,$responderText.Replace($stunGuardOld,$stunGuardNew),$utf8NoBom)
} elseif (!$responderText.Contains($stunGuardNew)) {
    throw "Expected STUN responder guard not found in $responder"
}
$dest=Join-Path $upstream 'easytier/src/bin'
New-Item -ItemType Directory -Force $dest | Out-Null
$entry=Join-Path $repo 'transport/windows/langate-engine.rs'
if (!(Test-Path "$dest/langate-engine.rs") -or (Get-FileHash $entry).Hash -ne (Get-FileHash "$dest/langate-engine.rs").Hash) {
    Copy-Item -LiteralPath $entry -Destination $dest -Force
}
$env:CARGO_HOME=Join-Path $repo '.cache/cargo'
$env:CARGO_TARGET_DIR=Join-Path $repo '.cache/et-target'
if (Test-Path "$repo/.cache/rustup") { $env:RUSTUP_HOME=Join-Path $repo '.cache/rustup' }
$env:PATH=(Join-Path $env:CARGO_HOME 'bin')+';'+$env:PATH
$env:PROTOC=Join-Path $Cache 'protoc/bin/protoc.exe'
$env:PROTOC_INCLUDE=Join-Path $Cache 'protoc/include'
if (!(Test-Path $env:PROTOC)) { Expand-Archive -LiteralPath $tools -DestinationPath "$Cache/protoc" -Force }
$version=[regex]::Match((Get-Content (Join-Path $repo 'Cargo.toml') -Raw),'(?m)^version = "(\d+\.\d+\.\d+)"').Groups[1].Value
$parts=$version.Split('.')
$verComma="$($parts[0]),$($parts[1]),$($parts[2]),0"
$rcExe=(Get-Command rc.exe -ErrorAction SilentlyContinue).Source
if (!$rcExe) {
    $kits=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    if (Test-Path -LiteralPath $kits) {
        $rcExe=Get-ChildItem -LiteralPath $kits -Recurse -Filter rc.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.DirectoryName -like '*\x64' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}
if (!$rcExe) { throw 'Windows SDK rc.exe not found' }
$icon=(Resolve-Path (Join-Path $repo 'assets/icon/langate.ico')).Path.Replace('\','\\')
$rcDir=Join-Path $env:CARGO_TARGET_DIR 'res'
New-Item -ItemType Directory -Force $rcDir | Out-Null
$rcFile=Join-Path $rcDir 'langate-engine.rc'
$resFile=Join-Path $rcDir 'langate-engine.res'
@"
#pragma code_page(65001)
1 ICON "$icon"
1 VERSIONINFO
FILEVERSION $verComma
PRODUCTVERSION $verComma
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "FileDescription", "Langate Network Engine\0"
            VALUE "FileVersion", "$version\0"
            VALUE "InternalName", "langate-engine\0"
            VALUE "OriginalFilename", "langate-engine.exe\0"
            VALUE "ProductName", "Langate\0"
            VALUE "ProductVersion", "$version\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"@ | Set-Content -LiteralPath $rcFile -Encoding ASCII
& $rcExe /nologo /fo $resFile $rcFile
if ($LASTEXITCODE) { throw 'Could not compile langate-engine Windows resources' }
& cargo rustc --release --locked --manifest-path "$upstream/Cargo.toml" -p easytier --bin langate-engine --no-default-features --features 'tun,management,ring-crypto,tcp-hole-punch,easytier-core/proxy-packet' -- -C "link-arg=$resFile"
if ($LASTEXITCODE) { throw 'Langate network engine build failed' }
Copy-Item -LiteralPath "$env:CARGO_TARGET_DIR/release/langate-engine.exe" -Destination $Output -Force
