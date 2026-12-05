[CmdletBinding()]
param(
    [uri]$ProbeUrl = 'https://example.com/',
    [switch]$LaunchOnly
)

$ErrorActionPreference = 'Stop'
if ($ProbeUrl.Scheme -ne 'https' -or $ProbeUrl.UserInfo) { throw 'Use a public HTTPS probe URL without credentials.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $LaunchOnly -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -ProbeUrl "{1}"' -f $PSCommandPath, $ProbeUrl.AbsoluteUri
    $elevated = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -PassThru
    $null = $elevated.Handle
    $elevated.WaitForExit()
    exit $elevated.ExitCode
}

function Wait-SmokeCondition($Description, [scriptblock]$Condition, [int]$Seconds = 20) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out waiting for $Description."
}

function Get-LoopbackPort {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { return $listener.LocalEndpoint.Port } finally { $listener.Stop() }
}

function Test-LoopbackPort([int]$Port) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect([Net.IPAddress]::Loopback, $Port)
        return $true
    } catch [Net.Sockets.SocketException] {
        return $false
    } finally { $client.Dispose() }
}

function Invoke-Tauri([string]$Command, [hashtable]$Arguments = @{}) {
    $commandJson = ConvertTo-Json -InputObject $Command -Compress
    $argumentsJson = ConvertTo-Json -InputObject $Arguments -Compress -Depth 12
    $request = @{
        id = 1
        method = 'Runtime.evaluate'
        params = @{
            expression = "window.__TAURI_INTERNALS__.invoke($commandJson, $argumentsJson)"
            awaitPromise = $true
            returnByValue = $true
        }
    } | ConvertTo-Json -Compress -Depth 8
    $timeout = [Threading.CancellationTokenSource]::new(30000)
    $buffer = [ArraySegment[byte]]::new((New-Object byte[] 8192))
    try {
        $outbound = [ArraySegment[byte]]::new([Text.Encoding]::UTF8.GetBytes($request))
        $socket.SendAsync($outbound, [Net.WebSockets.WebSocketMessageType]::Text, $true, $timeout.Token).GetAwaiter().GetResult() | Out-Null
        do {
            $message = [IO.MemoryStream]::new()
            try {
                do {
                    $frame = $socket.ReceiveAsync($buffer, $timeout.Token).GetAwaiter().GetResult()
                    if ($frame.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw 'WebView disconnected.' }
                    $message.Write($buffer.Array, $buffer.Offset, $frame.Count)
                } until ($frame.EndOfMessage)
                $reply = [Text.Encoding]::UTF8.GetString($message.ToArray()) | ConvertFrom-Json
            } finally { $message.Dispose() }
        } until ($reply.id -eq 1)
        if ($reply.error) { throw "CDP $Command failed: $($reply.error.message)" }
        if ($reply.result.exceptionDetails) {
            $exception = $reply.result.exceptionDetails.exception
            throw "Tauri $Command failed: $($exception.value) $($exception.description)"
        }
        return $reply.result.result.value
    } finally { $timeout.Dispose() }
}

function Invoke-Engine([string]$Command, [hashtable]$Arguments = @{}) {
    $request = @{ command = $Command; arguments = $Arguments } | ConvertTo-Json -Compress -Depth 12
    $payload = [Text.Encoding]::UTF8.GetBytes("$request`n")
    $driver.StandardInput.BaseStream.Write($payload, 0, $payload.Length)
    $driver.StandardInput.BaseStream.Flush()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $remaining = [Math]::Max(0, 30000 - $timer.ElapsedMilliseconds)
        $read = $driver.StandardOutput.ReadLineAsync()
        if (-not $read.Wait([int]$remaining)) { throw "Timed out waiting for engine command $Command." }
        $line = $read.Result
        if ($null -eq $line) { throw "Engine process exited during $Command. See engine.stderr.log." }
    } until ($line.StartsWith('surge-smoke '))
    $reply = $line.Substring('surge-smoke '.Length) | ConvertFrom-Json
    if ($reply.error) { throw "Engine $Command failed: $($reply.error)" }
    return $reply.value
}

function Invoke-Probe([string[]]$CurlOptions) {
    & curl.exe --ipv4 --fail --silent --show-error --max-time 20 --output NUL @CurlOptions $ProbeUrl.AbsoluteUri
    if ($LASTEXITCODE -ne 0) { throw "HTTPS probe failed with curl exit $LASTEXITCODE." }
}

function Refresh-WinInet {
    if (-not ('SurgeSmoke.WinInet' -as [type])) {
        Add-Type -Namespace SurgeSmoke -Name WinInet -MemberDefinition @'
        [System.Runtime.InteropServices.DllImport("wininet.dll", EntryPoint = "InternetSetOptionW")]
        public static extern bool SetOption(System.IntPtr handle, int option, System.IntPtr buffer, int length);
'@
    }
    [SurgeSmoke.WinInet]::SetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
    [SurgeSmoke.WinInet]::SetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
}

$work = Join-Path $env:LOCALAPPDATA 'SurgeVmwareSmoke'
$appData = Join-Path $env:LOCALAPPDATA 'io.surgewin.desktop.vmware-smoke'
$kernelDir = Join-Path $appData 'bin'
$rulesetDir = Join-Path $appData 'rulesets'
New-Item -ItemType Directory -Path $work, $kernelDir, $rulesetDir -Force | Out-Null
$exe = Join-Path $work 'surge-vmware-smoke.exe'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'surge-vmware-smoke.exe') -Destination $exe -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'sing-box.exe') -Destination $kernelDir -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'geoip-cn.srs') -Destination $rulesetDir -Force

function Test-DesktopLaunch {
    $socket = $null
    $desktop = $null
    $debugPort = Get-LoopbackPort
    $oldArguments = $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS
    $web = [Net.WebClient]::new()
    $web.Proxy = $null
    try {
        $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=$debugPort --remote-debugging-address=127.0.0.1"
        $desktop = Start-Process -FilePath $exe -WorkingDirectory $work -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $work 'app.stdout.log') -RedirectStandardError (Join-Path $work 'app.stderr.log')
        $null = $desktop.Handle
        $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $oldArguments
        $endpoint = "http://127.0.0.1:$debugPort/json/list"
        try {
            Wait-SmokeCondition 'the Tauri WebView (requires WebView2 Runtime)' {
                if ($desktop.HasExited) { throw "Desktop process exited with code $($desktop.ExitCode). See app.stderr.log." }
                try {
                    $targets = @($web.DownloadString($endpoint) | ConvertFrom-Json)
                    $page = $targets | Where-Object { $_.type -eq 'page' -and $_.url -match '^https?://tauri\.localhost(?:/|$)' } | Select-Object -First 1
                    return [bool]$page.webSocketDebuggerUrl
                } catch { return $false }
            } 45
        } catch {
            $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $debugPort -ErrorAction SilentlyContinue)
            $webViewProcesses = @(Get-CimInstance Win32_Process -Filter "Name = 'msedgewebview2.exe'" -ErrorAction SilentlyContinue | Where-Object CommandLine -Like "*--remote-debugging-port=$debugPort*")
            Write-Warning "WebView debug port $debugPort has $($listeners.Count) listeners and $($webViewProcesses.Count) browser processes with the requested port."
            try { Write-Warning "WebView targets: $($web.DownloadString($endpoint))" } catch { Write-Warning $_.Exception.Message }
            throw
        }
        $page = @($web.DownloadString($endpoint) | ConvertFrom-Json) | Where-Object { $_.type -eq 'page' -and $_.url -match '^https?://tauri\.localhost(?:/|$)' } | Select-Object -First 1
        $socket = [Net.WebSockets.ClientWebSocket]::new()
        $connectTimeout = [Threading.CancellationTokenSource]::new(5000)
        try { $socket.ConnectAsync([uri]$page.webSocketDebuggerUrl, $connectTimeout.Token).GetAwaiter().GetResult() | Out-Null } finally { $connectTimeout.Dispose() }

        $status = Invoke-Tauri 'get_runtime_status'
        if ($status.platform -ne 'windows' -or -not $status.kernel.installed) { throw 'Windows Tauri runtime or staged sing-box kernel is unavailable.' }
        Write-Host "PASS: embedded WebView, Tauri IPC and $($status.kernel.version)"
    } finally {
        $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $oldArguments
        if ($desktop -and -not $desktop.HasExited) { Stop-Process -Id $desktop.Id -ErrorAction SilentlyContinue }
        if ($socket) { $socket.Dispose() }
        $web.Dispose()
    }
}

if ($LaunchOnly) {
    Start-Transcript -Path (Join-Path $work 'launch.log') -Force | Out-Null
    try { Test-DesktopLaunch } finally { Stop-Transcript | Out-Null }
    return
}

$proxyKey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$proxyValues = @{}
$settings = $null
$driver = $null
$driverErrors = $null
Start-Transcript -Path (Join-Path $work 'smoke.log') -Force | Out-Null
try {
    if (Get-NetTCPConnection -State Listen -LocalPort 19090 -ErrorAction SilentlyContinue) { throw 'Port 19090 is already in use. Stop the other proxy client first.' }
    if (Get-NetIPAddress -InterfaceAlias SurgeTun -IPAddress '172.19.0.1' -ErrorAction SilentlyContinue) { throw 'SurgeTun is already active. Stop the other proxy client first.' }
    $settings = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($proxyKey, $true)
    foreach ($name in 'ProxyEnable', 'ProxyServer', 'ProxyOverride') {
        if ($settings.GetValueNames() -contains $name) {
            $proxyValues[$name] = @($settings.GetValue($name, $null, 'DoNotExpandEnvironmentNames'), $settings.GetValueKind($name))
        }
    }

    $engine = Join-Path $work 'vmware_smoke.exe'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vmware_smoke.exe') -Destination $engine -Force
    $startInfo = [Diagnostics.ProcessStartInfo]::new($engine, ('"{0}"' -f $appData))
    $startInfo.WorkingDirectory = $work
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
    $driver = [Diagnostics.Process]::Start($startInfo)
    $driverErrors = $driver.StandardError.ReadToEndAsync()
    $status = Invoke-Engine 'get_runtime_status'
    if (-not $status.isElevated -or -not $status.kernel.installed) { throw 'The elevated runtime or staged sing-box kernel is unavailable.' }

    $defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
    if (-not $defaultRoute) { throw 'The VM is missing an IPv4 default route.' }
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $defaultRoute.InterfaceIndex -AddressFamily IPv4).ServerAddresses | Select-Object -First 1
    if (-not $dns) { throw 'The VM default network adapter has no IPv4 DNS server.' }
    $address = [Net.Dns]::GetHostAddresses($ProbeUrl.DnsSafeHost) | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
    if (-not $address) { throw 'The HTTPS probe needs an IPv4 address.' }
    $httpPort = Get-LoopbackPort
    do { $socksPort = Get-LoopbackPort } until ($socksPort -ne $httpPort)
    $profile = @"
[General]
loglevel = info
dns-server = $dns
skip-proxy = 127.0.0.1, localhost
http-listen = 127.0.0.1:$httpPort
socks5-listen = 127.0.0.1:$socksPort

[Rule]
DOMAIN,$($ProbeUrl.DnsSafeHost),DIRECT
GEOIP,CN,DIRECT
FINAL,DIRECT
"@
    Invoke-Engine 'save_profile' @{ profileName = 'vmware-smoke.conf'; rawContent = $profile } | Out-Null
    $trace = Invoke-Engine 'evaluate_rule_trace' @{ input = @{ urlOrHost = $ProbeUrl.AbsoluteUri } }
    if ($trace.finalLeafPolicy -ne 'DIRECT' -or -not $trace.matchedRule) { throw 'Rule trace did not select the test profile rule.' }

    $status = Invoke-Engine 'start_engine'
    if (-not $status.engineRunning) { throw "sing-box failed to start: $($status.lastError)" }
    Wait-SmokeCondition 'the HTTP and SOCKS5 listeners' {
        return (Test-LoopbackPort $httpPort) -and (Test-LoopbackPort $socksPort)
    } 10
    Invoke-Probe @('--noproxy', 'localhost', '--proxy', "http://127.0.0.1:$httpPort")
    Invoke-Probe @('--noproxy', 'localhost', '--proxy', "socks5h://127.0.0.1:$socksPort")
    Wait-SmokeCondition 'Clash traffic telemetry' { (Invoke-Engine 'get_telemetry_snapshot').totalDownloadBytes -gt 0 }
    Write-Host 'PASS: profile rule trace, live HTTP/SOCKS5 proxy and Clash telemetry'

    $status = Invoke-Engine 'set_system_proxy' @{ enabled = $true }
    if (-not $status.systemProxy.enabled -or $status.systemProxy.server -ne "127.0.0.1:$httpPort") { throw 'WinInet proxy did not enable.' }
    $systemProxy = [Net.WebRequest]::GetSystemWebProxy()
    $selectedProxy = $systemProxy.GetProxy($ProbeUrl)
    if ($selectedProxy.Host -ne '127.0.0.1' -or $selectedProxy.Port -ne $httpPort) { throw 'Windows did not select the Surge proxy for the probe URL.' }
    $request = [Net.WebRequest]::CreateHttp($ProbeUrl)
    $request.Proxy = $systemProxy
    $request.Timeout = 20000
    $response = $request.GetResponse()
    $response.Dispose()
    $status = Invoke-Engine 'set_system_proxy' @{ enabled = $false }
    if ($status.systemProxy.enabled) { throw 'WinInet proxy did not disable.' }
    Write-Host 'PASS: WinInet proxy selection, HTTPS and toggle'

    $status = Invoke-Engine 'set_tun_mode' @{ enabled = $true }
    if (-not $status.engineRunning -or -not $status.tunEnabled) { throw "WinTun failed to start: $($status.lastError)" }
    Wait-SmokeCondition 'the SurgeTun IPv4 route' {
        $route = Find-NetRoute -RemoteIPAddress $address.IPAddressToString -ErrorAction SilentlyContinue
        return [bool]($route | Where-Object InterfaceAlias -eq SurgeTun)
    }
    $resolve = '{0}:{1}:{2}' -f $ProbeUrl.DnsSafeHost, $ProbeUrl.Port, $address.IPAddressToString
    Invoke-Probe @('--noproxy', '*', '--resolve', $resolve)
    Wait-SmokeCondition 'TUN traffic telemetry' { (Invoke-Engine 'get_telemetry_snapshot').totalDownloadBytes -gt 0 }
    $status = Invoke-Engine 'stop_engine'
    if ($status.engineRunning -or $status.systemProxy.enabled) { throw 'Engine or system proxy is still running after stop.' }
    Wait-SmokeCondition 'SurgeTun cleanup' { -not (Get-NetIPAddress -InterfaceAlias SurgeTun -IPAddress '172.19.0.1' -ErrorAction SilentlyContinue) }
    Write-Host 'PASS: WinTun route, HTTPS through TUN and engine cleanup'
} finally {
    try {
        if ($driver) {
            $driver.StandardInput.Close()
            if (-not $driver.WaitForExit(5000)) {
                $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($driver.Id) AND Name = 'sing-box.exe'"
                foreach ($child in $children) { Stop-Process -Id $child.ProcessId -ErrorAction SilentlyContinue }
                Stop-Process -Id $driver.Id -ErrorAction SilentlyContinue
            }
            if ($driverErrors -and $driverErrors.Wait(5000)) {
                Set-Content -LiteralPath (Join-Path $work 'engine.stderr.log') -Value $driverErrors.Result -Encoding UTF8
            }
            $driver.Dispose()
        }
    } finally {
        if ($settings) {
            try {
                foreach ($name in 'ProxyEnable', 'ProxyServer', 'ProxyOverride') {
                    if ($proxyValues.ContainsKey($name)) {
                        $settings.SetValue($name, $proxyValues[$name][0], $proxyValues[$name][1])
                    } else { $settings.DeleteValue($name, $false) }
                }
                Refresh-WinInet
            } finally { $settings.Dispose() }
        }
        Stop-Transcript | Out-Null
    }
}
