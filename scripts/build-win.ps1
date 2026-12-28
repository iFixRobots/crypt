# Build out\blood-crypt.exe on Windows with the pinned Blood 0.0.21 SDK.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'This build requires Windows.' }

function Copy-Staged([string]$Source, [string]$Destination) {
    $staging = Join-Path '.blood' ('stage.' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $staging | Out-Null
    try {
        Copy-Item -LiteralPath $Source -Destination $staging -Recurse
        $staged = Join-Path $staging (Split-Path -Leaf $Source)
        $backup = $null
        if (Test-Path -LiteralPath $Destination) {
            $backup = Join-Path '.blood' ('old.' + [Guid]::NewGuid().ToString('N'))
            Move-Item -LiteralPath $Destination -Destination $backup
        }
        try {
            Move-Item -LiteralPath $staged -Destination $Destination
        } catch {
            if ($backup -and (Test-Path -LiteralPath $backup)) { Move-Item -LiteralPath $backup -Destination $Destination -ErrorAction SilentlyContinue }
            throw
        }
        if ($backup -and (Test-Path -LiteralPath $backup)) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue }
    } finally {
        if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Ensure-HttpReaderPatch([string]$PkgRoot) {
    $fetch = Join-Path $PkgRoot 'http\h1\fetch.blood'
    if (-not (Test-Path -LiteralPath $fetch -PathType Leaf)) { throw "Missing $fetch" }
    $src = [IO.File]::ReadAllText($fetch).Replace("`r`n", "`n")
    if ($src.Contains('pub fn http.Reader.head_cloned(')) { return }
    $anchor = 'pub fn http.Reader.consumed(r: http.Reader) -> u64 {'
    if (-not $src.Contains($anchor)) { throw "Unexpected pkg/http/h1/fetch.blood layout (anchor missing)" }
    $helpers = @(
        'pub fn http.Reader.push_bytes(mut r: http.Reader, bytes: [u8]) { r.plain.push_bytes(bytes) }',
        'pub fn http.Reader.plain_len(r: http.Reader) -> u64 { r.plain.len() }',
        'pub fn http.Reader.plain_view(r: http.Reader) -> [u8] from { r } { r.plain.view_of() }',
        'pub fn http.Reader.reserve_plain(mut r: http.Reader, cap: u64) { r.plain.reserve(cap) }',
        'pub fn http.Reader.zeroize_plain(mut r: http.Reader) { r.plain.zeroize() }',
        'pub fn http.Reader.reserve_body(mut r: http.Reader, cap: u64) { r.body.reserve(cap) }',
        'pub fn http.Reader.zeroize_body(mut r: http.Reader) { r.body.zeroize() }',
        'pub fn http.Reader.head_cloned(r: http.Reader) -> Option<http.ReplyHead> { r.head.clone() }',
        ''
    ) -join "`n"
    $idx = $src.IndexOf($anchor, [StringComparison]::Ordinal)
    $updated = $src.Substring(0, $idx) + $helpers + $src.Substring($idx)
    [IO.File]::WriteAllText($fetch, $updated, [Text.UTF8Encoding]::new($false))
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
Push-Location -LiteralPath $root
try {
    $sdk = if ($env:BLOOD_SDK) { $env:BLOOD_SDK } else { Join-Path $root '.toolchain\blood-0.0.21' }
    if (Test-Path -LiteralPath $sdk -PathType Container) {
        $sdk = (Resolve-Path -LiteralPath $sdk).ProviderPath
    }
    $blood = Join-Path $sdk 'bin\blood.exe'
    # Official Windows release zips place std-store under share\blood\std-store; also accept bin\std-store.
    $stdStore = Join-Path $sdk 'share\blood\std-store'
    if (-not (Test-Path -LiteralPath $stdStore -PathType Container)) {
        $stdStore = Join-Path $sdk 'bin\std-store'
    }
    if (-not (Test-Path -LiteralPath $blood -PathType Leaf) -or -not (Test-Path -LiteralPath $stdStore -PathType Container)) {
        throw 'Set BLOOD_SDK to the Blood 0.0.21 SDK for Windows (bin\blood.exe, share\blood\std-store, and pkg).'
    }
    $global:LASTEXITCODE = 0
    $verOut = @(& $blood --version)
    if ($LASTEXITCODE -ne 0 -or $verOut.Count -eq 0 -or -not ([string]$verOut[0]).StartsWith('blood 0.0.21 (#8cbab21a,')) {
        throw 'Crypt requires Blood 0.0.21 for Windows (#8cbab21a).'
    }

    $pkgRoot = Join-Path $root 'pkg'
    New-Item -ItemType Directory -Force -Path (Join-Path $root '.blood'), (Join-Path $root 'out') | Out-Null
    $needPkg = (-not (Test-Path -LiteralPath (Join-Path $pkgRoot 'ui') -PathType Container)) -or (-not (Test-Path -LiteralPath (Join-Path $pkgRoot 'http') -PathType Container))
    $sdkStamp = Join-Path $sdk 'pkg\.stamp'
    $pkgStamp = Join-Path $pkgRoot '.stamp'
    if (-not $needPkg -and (Test-Path -LiteralPath $sdkStamp -PathType Leaf)) {
        if (-not (Test-Path -LiteralPath $pkgStamp -PathType Leaf) -or
            ([IO.File]::ReadAllText($sdkStamp).Trim() -ne [IO.File]::ReadAllText($pkgStamp).Trim())) {
            $needPkg = $true
        }
    }
    if ($needPkg) {
        foreach ($name in 'ui', 'http') {
            if (-not (Test-Path -LiteralPath (Join-Path $sdk "pkg\$name") -PathType Container)) {
                throw "The Blood SDK is missing pkg\$name."
            }
        }
        Copy-Staged (Join-Path $sdk 'pkg') $pkgRoot
    }
    Ensure-HttpReaderPatch $pkgRoot

    # Provision pinned Microsoft.Web.WebView2 SDK (header + static loader lib) into .toolchain.
    $wv2Ver = '1.0.2903.40'
    $wv2Sha = 'ef128016dd1e51c59178c827ed5b8aa3322c57afa8675d930f8109505542ad74'
    $wv2Dir = Join-Path $root ".toolchain\webview2-$wv2Ver"
    $wv2Inc = Join-Path $wv2Dir 'build\native\include'
    $wv2LibDir = Join-Path $wv2Dir 'build\native\x64'
    if (-not (Test-Path -LiteralPath (Join-Path $wv2Inc 'WebView2.h') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $wv2LibDir 'WebView2LoaderStatic.lib') -PathType Leaf)) {
        New-Item -ItemType Directory -Force -Path (Join-Path $root '.toolchain') | Out-Null
        $wv2Zip = Join-Path $root ".blood\Microsoft.Web.WebView2.$wv2Ver.zip"
        & curl.exe --proto '=https' -fsSL --retry 3 --retry-delay 5 --connect-timeout 15 --max-time 180 `
            -o $wv2Zip "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/$wv2Ver"
        if ($LASTEXITCODE -ne 0) { throw "curl failed downloading WebView2 SDK ($LASTEXITCODE)" }
        $gotWv2Sha = (Get-FileHash -LiteralPath $wv2Zip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($gotWv2Sha -ne $wv2Sha) { Remove-Item -LiteralPath $wv2Zip -Force -ErrorAction SilentlyContinue; throw "WebView2 SDK SHA-256 mismatch: $gotWv2Sha" }
        $wv2Stage = Join-Path $root ('.blood\wv2-' + [Guid]::NewGuid().ToString('N'))
        try {
            Expand-Archive -LiteralPath $wv2Zip -DestinationPath $wv2Stage -Force
            Copy-Staged $wv2Stage $wv2Dir
        } finally {
            Remove-Item -LiteralPath $wv2Zip, $wv2Stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $env:INCLUDE = if ($env:INCLUDE) { "$wv2Inc;$($env:INCLUDE)" } else { $wv2Inc }
    $env:LIB = if ($env:LIB) { "$wv2LibDir;$($env:LIB)" } else { $wv2LibDir }

    $db = if ($env:BLOOD_DB) { $env:BLOOD_DB } else { Join-Path $root '.blood\store' }
    $global:LASTEXITCODE = 0
    & $blood --db $db --all-errors build crypt.main -o 'out\blood-crypt.exe' @args
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
