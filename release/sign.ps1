param(
    [string]$Setup,
    [string]$Client,
    [string]$Version,
    [string]$Notes,
    [string]$Output,
    [ValidateSet('VoyagerVPN/Langate','VoyagerVPN/Uplink')][string]$Product = 'VoyagerVPN/Langate',
    [switch]$Initialize
)
$ErrorActionPreference = 'Stop'
$name = 'VoyagerVPN.Uplink.Release.v1'
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$publicFile = Join-Path $PSScriptRoot 'public-key.txt'
if (![Security.Cryptography.CngKey]::Exists($name,$provider)) {
    if (!$Initialize -or (Test-Path $publicFile)) { throw 'Original Langate signing key is required on this publisher account.' }
    $parameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $parameters.Provider = $provider
    $parameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $parameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256,$name,$parameters)
} else { $key = [Security.Cryptography.CngKey]::Open($name,$provider) }
$signer = [Security.Cryptography.ECDsaCng]::new($key)
try {
    $xy = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $public = [Convert]::ToBase64String([byte[]](@(4) + $xy[8..71]))
    if ($Initialize -and !(Test-Path $publicFile)) { [IO.File]::WriteAllText($publicFile,$public) }
    if ([IO.File]::ReadAllText($publicFile).Trim() -cne $public) { throw 'Signing key differs from the key trusted by Langate.' }
    if ($Initialize) { return }
    if ($Version -cnotmatch '^\d+\.\d+\.\d+$' -or (Get-Item -LiteralPath $Setup).VersionInfo.FileVersion -cne $Version) {throw 'Installer version mismatch'}
    $revision = [uint16]0
    $revisionText = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '../server/revision.txt') -Raw).Trim()
    if (![uint16]::TryParse($revisionText, [ref]$revision) -or $revision -eq 0) { throw 'Invalid bundled server revision' }
    $history = [ordered]@{}
    $target = [version]$Version
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'notes') -File -Filter 'v*.md') {
        if ($file.BaseName -cmatch '^v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$') {
            $previous = $Matches[1]
            if ([version]$previous -lt $target) {
                $history.Add($previous, [IO.File]::ReadAllText($file.FullName).Trim())
            }
        }
    }
    $manifest = [ordered]@{product=$Product; version=$Version; size=(Get-Item -LiteralPath $Setup).Length;
        sha256=(Get-FileHash -LiteralPath $Setup).Hash.ToLowerInvariant(); client_sha256=(Get-FileHash -LiteralPath $Client).Hash.ToLowerInvariant();
        server_revision=$revision;
        notes=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Notes)).Trim(); history=$history}
    $utf8 = [Text.UTF8Encoding]::new($false)
    $payload = $utf8.GetBytes(($manifest | ConvertTo-Json -Depth 3 -Compress))
    $sig = $signer.SignData($payload,[Security.Cryptography.HashAlgorithmName]::SHA256)
    $envelope = @{payload=[Convert]::ToBase64String($payload);signature=[Convert]::ToBase64String($sig)} | ConvertTo-Json -Compress
    if ($utf8.GetByteCount($envelope) -gt 64KB) { throw 'Signed release exceeds the client manifest size limit.' }
    [IO.File]::WriteAllText($Output,$envelope,$utf8)
} finally { $signer.Dispose(); $key.Dispose() }

