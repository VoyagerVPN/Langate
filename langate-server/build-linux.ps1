#Requires -Version 5.1
param(
    [ValidateSet("all", "x86_64", "aarch64")]
    [string]$Arch = "all",
    [switch]$UpdateManifest
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CacheDir = Join-Path $RepoRoot ".cache\server-build"
$CargoHome = Join-Path $CacheDir "cargo-home"
$TargetDir = Join-Path $CacheDir "target"
$OutDir = Join-Path $RepoRoot ".cache\packages"

New-Item -ItemType Directory -Force -Path $CargoHome, $TargetDir, $OutDir | Out-Null

# 1. Ensure patched EasyTier v2.7.2 sources exist in .cache/easytier-272
python (Join-Path $PSScriptRoot "scripts\prepare-easytier.py")
if ($LASTEXITCODE -ne 0) { throw "prepare-easytier.py failed" }

# 2. Build (or reuse cached) Docker cross-compilation image
$ImageTag = "langate-server-builder:1.97.1"
docker build -t $ImageTag -f (Join-Path $PSScriptRoot "Dockerfile.build") $PSScriptRoot
if ($LASTEXITCODE -ne 0) { throw "docker build failed" }

$Targets = switch ($Arch) {
    "x86_64"  { @(@{ Name = "x86_64";  Triple = "x86_64-unknown-linux-musl" }) }
    "aarch64" { @(@{ Name = "aarch64"; Triple = "aarch64-unknown-linux-musl" }) }
    default   {
        @(
            @{ Name = "x86_64";  Triple = "x86_64-unknown-linux-musl" },
            @{ Name = "aarch64"; Triple = "aarch64-unknown-linux-musl" }
        )
    }
}

$Checksums = @{}

foreach ($t in $Targets) {
    $triple = $t.Triple
    $name = $t.Name
    Write-Host "==> Building langate-server ($triple, --features easytier)..." -ForegroundColor Cyan

    $buildCmd = @"
set -eu
export CARGO_HOME=/cache/cargo-home
export CARGO_TARGET_DIR=/cache/target
export RUSTFLAGS='-C target-feature=+crt-static'
cargo build --manifest-path /work/langate-server/Cargo.toml --release --features easytier --target $triple
cp "/cache/target/$triple/release/langate-server" "/out/langate-server-linux-$name"
chmod 0755 "/out/langate-server-linux-$name"
info=`$(file "/out/langate-server-linux-$name")
echo "`$info"
echo "`$info" | grep -Eq "statically linked|static-pie linked"
if readelf -l "/out/langate-server-linux-$name" | grep -q "INTERP"; then
    echo "ERROR: binary still requests a dynamic ELF interpreter!" >&2
    exit 1
fi
if [ "$name" = "x86_64" ]; then
    "/out/langate-server-linux-$name" version
fi
ls -lh "/out/langate-server-linux-$name"
"@
    $buildCmd = $buildCmd -replace "`r`n", "`n"
    $scriptPath = Join-Path $CacheDir "run-$name.sh"
    [System.IO.File]::WriteAllText($scriptPath, $buildCmd + "`n", [System.Text.UTF8Encoding]::new($false))

    docker run --rm `
        -v "${RepoRoot}:/work" `
        -v "${CacheDir}:/cache" `
        -v "${OutDir}:/out" `
        $ImageTag `
        sh "/cache/run-$name.sh"
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $triple" }

    $outPath = Join-Path $OutDir "langate-server-linux-$name"
    $sha = (Get-FileHash -Algorithm SHA256 -Path $outPath).Hash.ToLowerInvariant()
    $Checksums[$name] = $sha
    Write-Host "    $outPath -> sha256=$sha" -ForegroundColor Green
}

if ($UpdateManifest) {
    $rev = [int]((Get-Content -Raw -Path (Join-Path $RepoRoot "server\revision.txt")).Trim())
    $manifestPath = Join-Path $RepoRoot "server\releases.json"
    $manifest = Get-Content -Raw -Path $manifestPath | ConvertFrom-Json
    $manifest.revision = $rev
    foreach ($k in $Checksums.Keys) {
        $manifest.$k.url = "https://github.com/VoyagerVPN/Langate/releases/download/server-r$rev/langate-server-linux-$k"
        $manifest.$k.sha256 = $Checksums[$k]
    }
    $json = ($manifest | ConvertTo-Json -Depth 4) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($manifestPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Updated $manifestPath (revision $rev) with fresh SHA-256 digests (UTF-8 no BOM)." -ForegroundColor Green
}
