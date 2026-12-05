[CmdletBinding()]
param(
    [string]$ProfilePath
)

$ErrorActionPreference = 'Stop'
$reports = '\\vmware-host\Shared Folders\SurgeSmokeResults'
$work = Join-Path $env:LOCALAPPDATA 'SurgeVmwareSmoke'
$appData = Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop.vmware-smoke'
$kernelDir = Join-Path $appData 'bin'
$rulesetDir = Join-Path $appData 'rulesets'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$logFile = Join-Path $work 'verify-fix.log'
Start-Transcript -Path $logFile -Force | Out-Null
$progressFile = $null
$driver = $null
$driverErrors = $null
$exitCode = 1

function Write-ProgressLine([string]$Message) {
    Write-Host $Message
    if ($progressFile) {
        Add-Content -LiteralPath $progressFile -Value "$(Get-Date -Format 'HH:mm:ss') $Message" -Encoding UTF8 -ErrorAction SilentlyContinue
    }
}

function Invoke-Engine([string]$Command, [hashtable]$Arguments = @{}, [int]$TimeoutSeconds = 30) {
    $request = @{ command = $Command; arguments = $Arguments } | ConvertTo-Json -Compress -Depth 12
    $payload = [Text.Encoding]::UTF8.GetBytes("$request`n")
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $inputStream = $driver.StandardInput.BaseStream
    $write = $inputStream.WriteAsync($payload, 0, $payload.Length)
    if (-not $write.Wait(10000)) { throw "Timed out sending engine command $Command." }
    # A short JSON request can stay buffered until the pipe is flushed.
    $flush = $inputStream.FlushAsync()
    if (-not $flush.Wait(10000)) { throw "Timed out flushing engine command $Command." }
    $nextUpdate = 5
    do {
        $read = $driver.StandardOutput.ReadLineAsync()
        while (-not $read.Wait(1000)) {
            $elapsed = [int][Math]::Floor($timer.Elapsed.TotalSeconds)
            if ($elapsed -ge $TimeoutSeconds) { throw "Timed out waiting for $Command after ${elapsed}s." }
            if ($elapsed -ge $nextUpdate) {
                Write-ProgressLine "  Waiting for $Command (${elapsed}s / ${TimeoutSeconds}s)..."
                $nextUpdate = $elapsed + 5
            }
        }
        $line = $read.Result
        if ($null -eq $line) { throw "Engine exited during $Command." }
        if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw "Timed out waiting for $Command after ${TimeoutSeconds}s." }
    } until ($line.StartsWith('surge-smoke '))
    $reply = $line.Substring('surge-smoke '.Length) | ConvertFrom-Json
    if ($reply.error) { throw "Engine $Command failed: $($reply.error)" }
    return $reply.value
}

try {
    if (Test-Path -LiteralPath $reports -PathType Container) {
        $progressFile = Join-Path $reports 'verify-fix.progress.log'
        Set-Content -LiteralPath $progressFile -Value (Get-Date -Format o) -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $kernelDir, $rulesetDir -Force | Out-Null
    foreach ($name in @('vmware_smoke.exe', 'sing-box.exe', 'geoip-cn.srs')) {
        Write-ProgressLine "Staging $name from the VMware shared folder..."
        $destination = switch ($name) {
            'sing-box.exe' { $kernelDir }
            'geoip-cn.srs' { $rulesetDir }
            default { $work }
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $destination -Force
    }

    # Locate user profile in guest (main app or smoke app)
    if (-not $ProfilePath) {
        foreach ($cand in @(
            (Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop\profiles\default.conf'),
            (Join-Path $appData 'profiles\default.conf')
        )) {
            if (Test-Path -LiteralPath $cand -PathType Leaf) {
                $ProfilePath = $cand
                break
            }
        }
    }
    if (-not $ProfilePath -or -not (Test-Path -LiteralPath $ProfilePath)) {
        throw 'No default.conf found in guest AppData. Please paste your profile into Surge first.'
    }
    $profileFile = Get-Item -LiteralPath $ProfilePath
    Write-Host "Using profile: $($profileFile.FullName) ($($profileFile.Length) bytes)"
    # Get-Content attaches PowerShell file metadata that ConvertTo-Json may traverse.
    $rawConf = [IO.File]::ReadAllText($profileFile.FullName, [Text.Encoding]::UTF8)

    # Pre-select working HK TAGSS node if present in profile
    if ($rawConf -match '香港家宽 01丨1x HK TAGSS') {
        $selPath = Join-Path $appData 'selected-policies.json'
        [IO.File]::WriteAllText($selPath, '{"Proxies":"HK","HK":"🇭🇰 香港家宽 01丨1x HK TAGSS"}', [Text.UTF8Encoding]::new($false))
        Write-Host 'Pre-selected HK -> 🇭🇰 香港家宽 01丨1x HK TAGSS for acceptance test.'
    }

    $engine = Join-Path $work 'vmware_smoke.exe'
    $si = [Diagnostics.ProcessStartInfo]::new($engine, ('"{0}"' -f $appData))
    $si.WorkingDirectory = $work
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $si.RedirectStandardInput = $true
    $si.RedirectStandardOutput = $true
    $si.RedirectStandardError = $true
    $si.StandardOutputEncoding = [Text.Encoding]::UTF8
    $si.StandardErrorEncoding = [Text.Encoding]::UTF8
    $driver = [Diagnostics.Process]::Start($si)
    $driverErrors = $driver.StandardError.ReadToEndAsync()

    Write-ProgressLine '--- 1a. Check driver and save profile ---'
    Invoke-Engine 'get_runtime_status' | Out-Null
    Write-ProgressLine 'Driver responded. Sending profile...'
    Invoke-Engine 'save_profile' @{ profileName = 'verify.conf'; rawContent = $rawConf } | Out-Null
    $remoteRules = [regex]::Matches($rawConf, '(?im)^\s*(?:RULE-SET|DOMAIN-SET),\s*"?https?://').Count
    # The engine downloads up to 8 rule sets at a time with a 12-second timeout per download.
    $startupTimeout = 45 + 12 * [int][Math]::Ceiling($remoteRules / 8)
    Write-Host 'Guest network interfaces and IPv4 default routes:'
    Get-NetAdapter | Select-Object Name, Status, ifIndex | Format-Table -AutoSize | Out-Host
    $defaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    if ($defaultRoutes.Count) {
        $defaultRoutes | Select-Object InterfaceAlias, NextHop, RouteMetric | Format-Table -AutoSize | Out-Host
    } else {
        Write-ProgressLine 'Windows reports no IPv4 default route.'
    }
    Write-ProgressLine "--- 1b. Start engine ($remoteRules remote rule references, up to ${startupTimeout}s) ---"
    $st = Invoke-Engine 'start_engine' -TimeoutSeconds $startupTimeout
    if (-not $st.engineRunning) { throw "Engine failed to start: $($st.lastError)" }
    Write-ProgressLine "Engine running on $($st.mixedListen) (controller $($st.controllerAddr))"

    Write-Host '--- 2. Rule Tester verification ---'
    foreach ($u in @('https://www.google.com/', 'https://api.openai.com/v1/responses', 'https://www.youtube.com/', 'https://claude.ai/')) {
        $tr = Invoke-Engine 'evaluate_rule_trace' @{ input = @{ urlOrHost = $u } }
        Write-Host "  TRACE [$u] -> L$($tr.matchedRule.lineNumber) $($tr.matchedRule.kind) policy=$($tr.matchedRule.policy) leaf=$($tr.finalLeafPolicy)"
    }

    Write-Host '--- 3. Enable Windows System Proxy & test Baidu + Google via System Proxy ---'
    $st = Invoke-Engine 'set_system_proxy' @{ enabled = $true }
    Write-Host "System proxy enabled=$($st.systemProxy.enabled) server=$($st.systemProxy.server)"
    $sysProxy = [Net.WebRequest]::GetSystemWebProxy()
    $failedProbes = @()

    foreach ($probe in @('https://www.baidu.com/', 'https://www.google.com/generate_204')) {
        $uri = [uri]$probe
        $sel = $sysProxy.GetProxy($uri)
        Write-Host "  Testing $probe via System Proxy ($sel) ..."
        $req = [Net.WebRequest]::CreateHttp($uri)
        $req.Proxy = $sysProxy
        $req.Timeout = 15000
        try {
            if (-not $st.systemProxy.enabled -or $sel.Authority -ne $st.systemProxy.server) {
                throw "Windows selected $sel instead of $($st.systemProxy.server)."
            }
            $resp = $req.GetResponse()
            try {
                $status = [int]$resp.StatusCode
                if ($status -lt 200 -or $status -ge 300) { throw "Unexpected HTTP status $status." }
                Write-Host "  PASS $probe -> HTTP $status"
            } finally {
                $resp.Dispose()
            }
        } catch {
            $failedProbes += $uri.Host
            Write-Host "  FAIL $probe -> $($_.Exception.Message)"
        }
    }

    Write-Host '--- 4. Telemetry snapshot (Recent Requests rule matching) ---'
    Start-Sleep -Milliseconds 1200
    $snap = Invoke-Engine 'get_telemetry_snapshot'
    Write-Host "TotalDown=$($snap.totalDownloadBytes), TotalUp=$($snap.totalUploadBytes), Requests=$($snap.requests.Count)"
    foreach ($r in ($snap.requests | Select-Object -First 15)) {
        Write-Host "  REQ $($r.targetHost):$($r.targetPort) -> final=$($r.finalNode) chain=($($r.policyChain -join '>')) L$($r.matchedRuleLine) $($r.matchedRuleRaw)"
    }

    Write-Host '--- 5. Node delay checks (DIRECT vs HK TAGSS) ---'
    $dDirect = & curl.exe -sS --max-time 6 --noproxy '*' 'http://127.0.0.1:19090/proxies/DIRECT/delay?url=http%3A%2F%2Fwww.aliyun.com&timeout=5000'
    $dTagss  = & curl.exe -sS --max-time 6 --noproxy '*' "http://127.0.0.1:19090/proxies/$([Uri]::EscapeDataString('🇭🇰 香港家宽 01丨1x HK TAGSS'))/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000"
    Write-Host "  DIRECT delay: $dDirect"
    Write-Host "  HK TAGSS delay: $dTagss"

    Invoke-Engine 'set_system_proxy' @{ enabled = $false } | Out-Null
    Invoke-Engine 'stop_engine' | Out-Null
    if ($failedProbes.Count) { throw "System proxy probes failed for $($failedProbes -join ', ')." }
    $exitCode = 0
    Write-ProgressLine 'DONE: Verification completed.'
} catch {
    Write-ProgressLine "FAILED: $($_.Exception.Message)"
} finally {
    if ($driver) {
        try { $driver.StandardInput.Close() } catch {}
        if (-not $driver.WaitForExit(4000)) { try { $driver.Kill() } catch {} }
        if ($driverErrors -and $driverErrors.Wait(3000)) {
            Set-Content -LiteralPath (Join-Path $work 'verify-engine.stderr.log') -Value $driverErrors.Result -Encoding UTF8
        }
        $driver.Dispose()
    }
    Stop-Transcript | Out-Null
    if (Test-Path -LiteralPath $reports) {
        Copy-Item -LiteralPath $logFile -Destination (Join-Path $reports 'verify-fix.log') -Force -ErrorAction SilentlyContinue
        if (Test-Path (Join-Path $work 'verify-engine.stderr.log')) {
            Copy-Item -LiteralPath (Join-Path $work 'verify-engine.stderr.log') -Destination (Join-Path $reports 'verify-engine.stderr.log') -Force -ErrorAction SilentlyContinue
        }
    }
    exit $exitCode
}
