[CmdletBinding()]
param([string]$KernelPath)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$config = Join-Path $PSScriptRoot 'tauri.conf.json'
if ($KernelPath) {
    $KernelPath = (Resolve-Path -LiteralPath $KernelPath).Path
} else {
    $KernelPath = Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop\bin\sing-box.exe'
}

Push-Location $repo
try {
    pnpm install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) { throw 'pnpm install failed.' }
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw 'Workspace tests failed.' }
    cargo build -p surge-engine --example vmware_smoke
    if ($LASTEXITCODE -ne 0) { throw 'Smoke engine build failed.' }
    pnpm tauri build --debug --no-bundle --config $config
    if ($LASTEXITCODE -ne 0) { throw 'Tauri debug build failed.' }
} finally {
    Pop-Location
}

$target = Join-Path $repo 'target'
if ($env:CARGO_TARGET_DIR) {
    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
        $target = $env:CARGO_TARGET_DIR
    } else {
        $target = Join-Path $repo $env:CARGO_TARGET_DIR
    }
}
$app = Join-Path $target 'debug\surge-vmware-smoke.exe'
$engine = Join-Path $target 'debug\examples\vmware_smoke.exe'
$bundle = Join-Path $repo 'target\vmware-smoke'
$download = $null
try {
    if (-not (Test-Path -LiteralPath $KernelPath -PathType Leaf)) {
        if ($PSBoundParameters.ContainsKey('KernelPath')) { throw "Kernel not found: $KernelPath" }
        $download = Join-Path $env:TEMP ('surge-vmware-kernel-' + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $download | Out-Null
        $version = '1.14.7'
        $asset = "sing-box-$version-windows-amd64.zip"
        $url = "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset"
        $zip = Join-Path $download $asset
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 180
        Expand-Archive -LiteralPath $zip -DestinationPath $download
        $KernelPath = Join-Path $download "sing-box-$version-windows-amd64\sing-box.exe"
    }

    & $KernelPath version
    if ($LASTEXITCODE -ne 0) { throw 'Cannot run the selected sing-box kernel.' }

    New-Item -ItemType Directory -Path $bundle -Force | Out-Null
    $geoipSource = Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop\rulesets\geoip-cn.srs'
    $geoipBundle = Join-Path $bundle 'geoip-cn.srs'
    if (Test-Path -LiteralPath $geoipSource -PathType Leaf) {
        Copy-Item -LiteralPath $geoipSource -Destination $geoipBundle -Force
    } else {
        $geoipTemp = Join-Path $bundle ('geoip-cn-' + [guid]::NewGuid() + '.tmp')
        $geoipUrls = @(
            'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs',
            'https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs'
        )
        try {
            $geoipReady = $false
            foreach ($url in $geoipUrls) {
                & curl.exe --noproxy '*' --fail --location --silent --show-error --max-time 20 --output $geoipTemp $url
                if ($LASTEXITCODE -eq 0) {
                    $geoipBytes = [IO.File]::ReadAllBytes($geoipTemp)
                    if ($geoipBytes.Length -gt 4 -and [Text.Encoding]::ASCII.GetString($geoipBytes, 0, 3) -eq 'SRS') {
                        Move-Item -LiteralPath $geoipTemp -Destination $geoipBundle -Force
                        $geoipReady = $true
                        break
                    }
                }
            }
            if (-not $geoipReady) { throw 'Could not stage geoip-cn.srs.' }
        } finally {
            if (Test-Path -LiteralPath $geoipTemp -PathType Leaf) {
                Remove-Item -LiteralPath $geoipTemp
            }
        }
    }
    Copy-Item -LiteralPath $app -Destination $bundle -Force
    Copy-Item -LiteralPath $engine -Destination $bundle -Force
    Copy-Item -LiteralPath $KernelPath -Destination (Join-Path $bundle 'sing-box.exe') -Force
    $smokeScripts = 'Invoke-Smoke.ps1', 'Run-Smoke.cmd', 'Verify-Fix.ps1', 'Run-Verify-Fix.cmd'
    foreach ($name in $smokeScripts) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $bundle -Force
    }
    Write-Host "VMware smoke bundle: $bundle"
} finally {
    if ($download) {
        $resolved = (Resolve-Path -LiteralPath $download).Path
        $tempRoot = (Resolve-Path -LiteralPath $env:TEMP).Path.TrimEnd('\') + '\'
        if ($resolved.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -and
            (Split-Path $resolved -Leaf) -like 'surge-vmware-kernel-*') {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
