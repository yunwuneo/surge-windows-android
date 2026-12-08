[CmdletBinding()]
param(
    [ValidatePattern('^v1\.12\.\d+$')][string]$Tag = 'v1.12.12',
    [string]$NdkPath
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$destination = Join-Path $repo 'android/surge-core/libs/libbox.aar'
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { $env:ANDROID_SDK_ROOT }
if (!$sdk -or !(Test-Path -LiteralPath $sdk -PathType Container)) {
    throw 'Set ANDROID_HOME to an Android SDK containing API 35 and a side-by-side NDK.'
}
if (!$NdkPath) { $NdkPath = $env:ANDROID_NDK_HOME }
if (!$NdkPath) { $NdkPath = $env:ANDROID_NDK_ROOT }
if (!$NdkPath -and (Test-Path -LiteralPath (Join-Path $sdk 'ndk'))) {
    $NdkPath = Get-ChildItem -LiteralPath (Join-Path $sdk 'ndk') -Directory |
        Sort-Object { [version]($_.Name -replace '-.*$', '') } -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}
if (!$NdkPath -or !(Test-Path -LiteralPath (Join-Path $NdkPath 'source.properties'))) {
    throw 'Install Android NDK r28 or newer and set ANDROID_NDK_HOME or pass -NdkPath.'
}
foreach ($command in @('git', 'go')) {
    if (!(Get-Command $command -ErrorAction SilentlyContinue)) { throw "Missing $command on PATH." }
}
if (!$env:JAVA_HOME -or !(Test-Path -LiteralPath (Join-Path $env:JAVA_HOME 'bin/javac.exe'))) {
    throw 'Set JAVA_HOME to a JDK installation (JDK 17 recommended).'
}

$buildRoot = Join-Path $repo "target/android/libbox/$Tag"
$source = Join-Path $buildRoot 'sing-box-upstream'
$toolsDir = Join-Path $buildRoot 'bin'
$aar = Join-Path $buildRoot 'libbox.aar'
New-Item -ItemType Directory -Force -Path $buildRoot, $toolsDir, (Split-Path $destination -Parent) | Out-Null
if (!(Test-Path -LiteralPath (Join-Path $source '.git'))) {
    & git clone --depth 1 --branch $Tag https://github.com/SagerNet/sing-box.git $source
    if ($LASTEXITCODE -ne 0) { throw "Could not obtain sing-box $Tag." }
}
$actualTag = & git -C $source describe --tags --exact-match HEAD
if ($LASTEXITCODE -ne 0 -or $actualTag -ne $Tag) { throw "The libbox checkout must be at $Tag." }
$sourceStatus = & git -C $source status --porcelain
if ($LASTEXITCODE -ne 0 -or $sourceStatus) { throw "The libbox checkout must match unmodified upstream $Tag." }

$oldEnv = @{}
foreach ($name in @('ANDROID_HOME', 'ANDROID_SDK_ROOT', 'ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT', 'GOBIN', 'PATH')) {
    $oldEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$env:ANDROID_HOME = $sdk
$env:ANDROID_SDK_ROOT = $sdk
$env:ANDROID_NDK_HOME = (Resolve-Path -LiteralPath $NdkPath).Path
$env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME
$env:GOBIN = $toolsDir
$env:PATH = "$toolsDir;$env:JAVA_HOME\bin;$env:PATH"

Push-Location $source
try {
    # Use the generator pinned by the chosen sing-box release.
    $mobileVersion = & go list -m -f '{{.Version}}' github.com/sagernet/gomobile
    if ($LASTEXITCODE -ne 0 -or !$mobileVersion) { throw 'Could not resolve the SagerNet gomobile version.' }
    & go install "github.com/sagernet/gomobile/cmd/gomobile@$mobileVersion" "github.com/sagernet/gomobile/cmd/gobind@$mobileVersion"
    if ($LASTEXITCODE -ne 0) { throw 'Installing SagerNet gomobile and gobind failed.' }
    $gomobile = Join-Path $toolsDir 'gomobile.exe'
    & $gomobile init
    if ($LASTEXITCODE -ne 0) { throw 'gomobile init failed.' }
    $tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_conntrack'
    $linkFlags = "-X github.com/sagernet/sing-box/constant.Version=$Tag -checklinkname=0 -s -w -extldflags=-Wl,-z,max-page-size=16384"
    $bindArgs = @('bind', '-v', '-target', 'android/arm64,android/amd64', '-androidapi', '26',
        '-javapkg=io.nekohasekai', '-libname=box', '-trimpath', '-buildvcs=false',
        '-ldflags', $linkFlags, '-tags', $tags, '-o', $aar, './experimental/libbox')
    & $gomobile @bindArgs
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $aar -PathType Leaf)) { throw 'Building libbox.aar failed.' }
    Copy-Item -LiteralPath $aar -Destination $destination -Force
    Write-Host "Built $destination ($Tag, arm64-v8a and x86_64)"
} finally {
    Pop-Location
    foreach ($name in $oldEnv.Keys) {
        [Environment]::SetEnvironmentVariable($name, $oldEnv[$name], 'Process')
    }
}
