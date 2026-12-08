[CmdletBinding()]
param(
    [string]$ApiUrl = 'https://updates.neo7.cn',
    [string]$AppName = 'surge',
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$Channel = 'beta',
    [Parameter(Mandatory = $true)]
    [string]$Platform,
    [Parameter(Mandatory = $true)]
    [string]$Arch,
    [string]$Updater = 'manual',
    [string]$Changelog = '',
    [string]$ChangelogFile = '',
    [bool]$Publish = $true,
    [bool]$Critical = $false,
    [string]$TokenFile = '',
    [Parameter(Mandatory = $true)]
    [string[]]$Files
)

$ErrorActionPreference = 'Stop'

function Read-Token {
    param([string]$Path)
    if ($env:FAYNOSYNC_TOKEN -and $env:FAYNOSYNC_TOKEN.Trim()) {
        return $env:FAYNOSYNC_TOKEN.Trim()
    }
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $value = [System.IO.File]::ReadAllText($Path).Trim()
        if ($value) { return $value }
    }
    throw 'FaynoSync token not found. Set FAYNOSYNC_TOKEN or pass -TokenFile.'
}

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if (!$curl) {
    throw 'curl.exe is required for FaynoSync presigned uploads.'
}

$ApiUrl = $ApiUrl.TrimEnd('/')
$token = Read-Token -Path $TokenFile

if ($ChangelogFile) {
    if (!(Test-Path -LiteralPath $ChangelogFile -PathType Leaf)) {
        throw "Changelog file not found: $ChangelogFile"
    }
    $Changelog = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $ChangelogFile).Path, [System.Text.UTF8Encoding]::new($false))
}

$resolvedFiles = @()
foreach ($file in $Files) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Artifact file not found: $file"
    }
    $fullPath = (Resolve-Path -LiteralPath $file).Path
    $info = Get-Item -LiteralPath $fullPath
    $md5 = (Get-FileHash -LiteralPath $fullPath -Algorithm MD5).Hash.ToLowerInvariant()
    $sha256 = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $resolvedFiles += [pscustomobject]@{
        Path   = $fullPath
        Name   = $info.Name
        Length = [int64]$info.Length
        MD5    = $md5
        SHA256 = $sha256
    }
}

if ($resolvedFiles.Count -eq 0) {
    throw 'At least one artifact file is required.'
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("faynosync-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $authConfig = Join-Path $tempDir 'auth.cfg'
    $escapedToken = $token.Replace('\', '\\').Replace('"', '\"')
    [System.IO.File]::WriteAllText($authConfig, "header = `"Authorization: Bearer $escapedToken`"`n", $utf8NoBom)

    $dataObj = [ordered]@{
        app_name = $AppName
        version  = $Version
        channel  = $Channel
        platform = $Platform
        arch     = $Arch
        updater  = $Updater
        publish  = $Publish
        critical = $Critical
    }
    if ($Changelog -ne '') {
        $dataObj['changelog'] = $Changelog
    }

    $dataJsonPath = Join-Path $tempDir 'data.json'
    [System.IO.File]::WriteAllText($dataJsonPath, ($dataObj | ConvertTo-Json -Compress -Depth 6), $utf8NoBom)

    $manifestItems = @()
    foreach ($f in $resolvedFiles) {
        $manifestItems += [ordered]@{
            name   = $f.Name
            md5    = $f.MD5
            sha256 = $f.SHA256
            length = $f.Length
        }
    }
    if ($manifestItems.Count -eq 1) {
        $manifestJson = '[' + ($manifestItems[0] | ConvertTo-Json -Compress -Depth 6) + ']'
    } else {
        $manifestJson = $manifestItems | ConvertTo-Json -Compress -Depth 6
    }

    $manifestJsonPath = Join-Path $tempDir 'files.json'
    [System.IO.File]::WriteAllText($manifestJsonPath, $manifestJson, $utf8NoBom)

    # 1. POST /upload/init
    Write-Host "[1/3] Initializing presigned upload: app=$AppName version=$Version channel=$Channel platform=$Platform arch=$Arch files=$($resolvedFiles.Count)"
    $initRespPath = Join-Path $tempDir 'init-resp.json'
    $initErr = & $curl.Source -sS --fail-with-body -K $authConfig `
        -X POST "$ApiUrl/upload/init" `
        -F "data=<$dataJsonPath" `
        -F "files=<$manifestJsonPath" `
        -o $initRespPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        $body = if (Test-Path -LiteralPath $initRespPath) { [System.IO.File]::ReadAllText($initRespPath, $utf8NoBom) } else { '' }
        throw "POST /upload/init failed (exit $LASTEXITCODE): $initErr $body"
    }

    $initResp = [System.IO.File]::ReadAllText($initRespPath, $utf8NoBom) | ConvertFrom-Json
    if (!$initResp.upload_id) {
        throw "POST /upload/init did not return upload_id."
    }
    $uploadId = [string]$initResp.upload_id
    Write-Host "      upload_id=$uploadId"

    # 2. Direct PUT to presigned OSS URLs
    foreach ($f in $resolvedFiles) {
        $target = @($initResp.files | Where-Object { $_.name -eq $f.Name }) | Select-Object -First 1
        if (!$target -or !$target.url) {
            throw "No presigned URL returned for file '$($f.Name)'."
        }
        $method = if ($target.method) { [string]$target.method } else { 'PUT' }
        $putArgs = @('-sS', '--fail-with-body', '-X', $method)
        if ($target.headers) {
            foreach ($prop in $target.headers.PSObject.Properties) {
                $putArgs += '-H'
                $putArgs += "$($prop.Name): $($prop.Value)"
            }
        }
        $putRespPath = Join-Path $tempDir 'put-resp.txt'
        $putArgs += @('-T', $f.Path, '-o', $putRespPath, [string]$target.url)

        Write-Host "[2/3] Uploading $($f.Name) ($([Math]::Round($f.Length / 1MB, 2)) MiB, sha256=$($f.SHA256.Substring(0, 12))...)"
        $putErr = & $curl.Source @putArgs 2>&1
        if ($LASTEXITCODE -ne 0) {
            $body = if (Test-Path -LiteralPath $putRespPath) { [System.IO.File]::ReadAllText($putRespPath, $utf8NoBom) } else { '' }
            throw "Presigned $method failed for '$($f.Name)' (exit $LASTEXITCODE): $putErr $body"
        }
    }

    # 3. POST /upload/complete
    Write-Host "[3/3] Completing upload_id=$uploadId"
    $completeJsonPath = Join-Path $tempDir 'complete.json'
    [System.IO.File]::WriteAllText($completeJsonPath, (@{ upload_id = $uploadId } | ConvertTo-Json -Compress), $utf8NoBom)
    $completeRespPath = Join-Path $tempDir 'complete-resp.json'
    $completeErr = & $curl.Source -sS --fail-with-body -K $authConfig `
        -X POST "$ApiUrl/upload/complete" `
        -H 'Content-Type: application/json' `
        --data-binary "@$completeJsonPath" `
        -o $completeRespPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        $body = if (Test-Path -LiteralPath $completeRespPath) { [System.IO.File]::ReadAllText($completeRespPath, $utf8NoBom) } else { '' }
        throw "POST /upload/complete failed (exit $LASTEXITCODE): $completeErr $body"
    }

    $completeBody = [System.IO.File]::ReadAllText($completeRespPath, $utf8NoBom)
    Write-Host "Upload completed: $completeBody"

    [pscustomobject]@{
        UploadId = $uploadId
        AppName  = $AppName
        Version  = $Version
        Channel  = $Channel
        Platform = $Platform
        Arch     = $Arch
        Files    = $resolvedFiles
    }
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
