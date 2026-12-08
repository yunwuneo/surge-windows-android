[CmdletBinding()]
param(
    [switch]$Release,
    [switch]$NoQuickJs,
    [string]$NdkPath
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$project = Join-Path $repo 'android'
$targets = @('aarch64-linux-android', 'x86_64-linux-android')
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { $env:ANDROID_SDK_ROOT }
if (!$sdk -or !(Test-Path -LiteralPath (Join-Path $sdk 'platforms/android-35/android.jar'))) {
    throw 'Set ANDROID_HOME to the SDK root and install Android SDK Platform 35.'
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
$llvm = Join-Path (Resolve-Path -LiteralPath $NdkPath).Path 'toolchains/llvm/prebuilt/windows-x86_64'
if (!(Test-Path -LiteralPath (Join-Path $llvm 'bin/clang.exe'))) { throw "Invalid Windows NDK toolchain: $llvm" }
if (!(Test-Path -LiteralPath (Join-Path $project 'surge-core/libs/libbox.aar') -PathType Leaf)) {
    throw 'Missing android/surge-core/libs/libbox.aar. Run scripts/android/Build-Libbox.ps1 first.'
}

$installed = & rustup target list --installed
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect rustup targets.' }
$missing = $targets | Where-Object { $_ -notin $installed }
if ($missing) { throw "Install the missing Rust targets: rustup target add $($missing -join ' ')" }
& cargo ndk --version
if ($LASTEXITCODE -ne 0) { throw 'Install cargo-ndk with: cargo install --locked cargo-ndk' }
$gradle = Join-Path $project 'gradlew.bat'
$readelf = Join-Path $llvm 'bin/llvm-readelf.exe'
if (!(Test-Path -LiteralPath $readelf -PathType Leaf)) { throw "Missing $readelf" }

function Test-ApkElfAlignment([string]$Apk, [string]$ReadElf) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Apk)
    $tempLibrary = [IO.Path]::GetTempFileName()
    try {
        foreach ($abi in @('arm64-v8a', 'x86_64')) {
            $libraries = @($archive.Entries | Where-Object { $_.FullName -like "lib/$abi/*.so" })
            foreach ($required in @('libjnidispatch.so', 'libbox.so', 'libsurge_uniffi.so')) {
                if ($required -notin $libraries.Name) { throw "$Apk is missing lib/$abi/$required" }
            }
            foreach ($library in $libraries) {
                [IO.Compression.ZipFileExtensions]::ExtractToFile($library, $tempLibrary, $true)
                $headers = & $ReadElf --program-headers --wide $tempLibrary
                if ($LASTEXITCODE -ne 0) { throw "llvm-readelf failed for $($library.FullName) in $Apk" }
                $loadHeaders = @($headers | Where-Object { $_ -match '^\s*LOAD\s+' })
                if (!$loadHeaders) { throw "No PT_LOAD segments in $($library.FullName) in $Apk" }
                $alignments = foreach ($header in $loadHeaders) {
                    if ($header -notmatch '\s+0x([a-fA-F0-9]+)\s*$') {
                        throw "Could not read PT_LOAD alignment for $($library.FullName): $header"
                    }
                    if ([Convert]::ToUInt64($Matches[1], 16) -lt 16384) {
                        throw "PT_LOAD alignment below 16 KB for $($library.FullName): $header"
                    }
                    "0x$($Matches[1])"
                }
                Write-Host "$($library.FullName): PT_LOAD $($alignments -join ', ')"
            }
        }
    } finally {
        $archive.Dispose()
        Remove-Item -LiteralPath $tempLibrary
    }
}

$changes = @{
    ANDROID_HOME = $sdk
    ANDROID_NDK_HOME = (Resolve-Path -LiteralPath $NdkPath).Path
    ANDROID_NDK_ROOT = (Resolve-Path -LiteralPath $NdkPath).Path
}
if (!$NoQuickJs) {
    $clangPath = $env:LIBCLANG_PATH
    if (!$clangPath) {
        $candidates = @(
            (Join-Path $llvm 'bin'),
            (Join-Path $env:ProgramFiles 'LLVM/bin')
        )
        $clangPath = $candidates | Where-Object {
            Test-Path -LiteralPath (Join-Path $_ 'libclang.dll') -PathType Leaf
        } | Select-Object -First 1
    }
    if (!$clangPath) { throw 'Install LLVM for Windows and set LIBCLANG_PATH to its bin directory, or use -NoQuickJs.' }
    $changes['LIBCLANG_PATH'] = $clangPath
    $clangResourceDirectory = & (Join-Path $llvm 'bin/clang.exe') --print-resource-dir
    if ($LASTEXITCODE -ne 0 -or !$clangResourceDirectory) { throw 'Could not locate the NDK Clang resource directory.' }
}
foreach ($target in $targets) {
    $underscored = $target.Replace('-', '_')
    if (!$NoQuickJs) {
        # Bindgen checks the dashed target first. cargo-ndk sets its own underscored key.
        $changes["BINDGEN_EXTRA_CLANG_ARGS_$target"] =
            "--target=$target" + '26 --sysroot="' + (Join-Path $llvm 'sysroot').Replace('\', '/') +
            '" -resource-dir "' + $clangResourceDirectory + '"'
    }
    $rustFlagsVar = 'CARGO_TARGET_' + $underscored.ToUpperInvariant() + '_RUSTFLAGS'
    $changes[$rustFlagsVar] = (
        [Environment]::GetEnvironmentVariable($rustFlagsVar, 'Process') + ' -C link-arg=-Wl,-z,max-page-size=16384'
    ).Trim()
}
$oldEnv = @{}
foreach ($name in $changes.Keys) {
    $oldEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $changes[$name], 'Process')
}

Push-Location $repo
try {
    $cargoArgs = @('build', '-p', 'surge-uniffi', '--lib')
    if ($Release) { $cargoArgs += '--release' }
    if ($NoQuickJs) { $cargoArgs += '--no-default-features' }
    $jni = Join-Path $project 'surge-core/src/main/jniLibs'
    & cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o $jni @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw 'Building Android Rust libraries failed.' }

    & (Join-Path $PSScriptRoot 'Generate-Bindings.ps1') -Release:$Release

    $task = if ($Release) { ':app:assembleRelease' } else { ':app:assembleDebug' }
    & $gradle -p $project $task
    if ($LASTEXITCODE -ne 0) { throw "Gradle $task failed." }
    $variant = if ($Release) { 'release' } else { 'debug' }
    $apk = Join-Path $project "app/build/outputs/apk/$variant/app-$variant.apk"
    if ($Release) { $apk = Join-Path $project 'app/build/outputs/apk/release/app-release-unsigned.apk' }
    Test-ApkElfAlignment $apk $readelf
    Write-Host "APK output: $apk"
} finally {
    Pop-Location
    foreach ($name in $oldEnv.Keys) {
        [Environment]::SetEnvironmentVariable($name, $oldEnv[$name], 'Process')
    }
}
