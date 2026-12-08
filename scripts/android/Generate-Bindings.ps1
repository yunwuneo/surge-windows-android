[CmdletBinding()]
param([switch]$Release)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$outDir = Join-Path $repo 'android/surge-core/src/main/java'
$binding = Join-Path $outDir 'uniffi/surge_uniffi/surge_uniffi.kt'
$config = Join-Path $repo 'crates/surge-uniffi/uniffi.toml'
$profile = @()
if ($Release) { $profile = @('--release') }

Push-Location $repo
try {
    # Library-mode generation reads metadata from a native host build, even in an Android checkout.
    # Enable the CLI only for the second Cargo invocation.
    $artifacts = & cargo build -p surge-uniffi --lib --target host-tuple @profile --message-format=json-render-diagnostics |
        ForEach-Object {
            $entry = ConvertFrom-Json -InputObject $_
            if ($entry.reason -eq 'compiler-artifact' -and
                $entry.target.name -eq 'surge_uniffi' -and
                $entry.target.crate_types -contains 'cdylib') {
                $entry.filenames
            }
        }
    if ($LASTEXITCODE -ne 0) { throw 'Building the surge-uniffi host library failed.' }

    $library = $artifacts | Where-Object {
        (Split-Path $_ -Leaf) -in @('surge_uniffi.dll', 'libsurge_uniffi.so', 'libsurge_uniffi.dylib')
    } | Select-Object -First 1
    if (!$library -or !(Test-Path -LiteralPath $library -PathType Leaf)) {
        throw 'Cargo did not produce a surge_uniffi host library.'
    }

    & cargo run -p surge-uniffi --target host-tuple @profile --features bindgen-cli --bin uniffi-bindgen -- `
        generate --library $library --config $config --language kotlin --out-dir $outDir --no-format
    if ($LASTEXITCODE -ne 0) { throw 'Generating the UniFFI Kotlin bindings failed.' }

    if (!(Test-Path -LiteralPath $binding -PathType Leaf) -or (Get-Item -LiteralPath $binding).Length -eq 0) {
        throw "The generated Kotlin binding is missing or empty: $binding"
    }

    # UniFFI 0.29 declares both the rich error field `message` and a second Throwable.message getter.
    # Override the inherited property with the field itself to preserve the Rust/Kotlin wire format.
    $duplicateMessage = '(?m)^([ \t]+)val `message`: kotlin\.String(\r?\n[ \t]+\) : (?:PlatformCallbackException|SurgeFfiException)\(\)) \{\r?\n[ \t]+override val message\r?\n[ \t]+get\(\) = "message=\$\{ `message` \}"\r?\n[ \t]+\}'
    $source = [IO.File]::ReadAllText($binding)
    $corrected = [regex]::Replace($source, $duplicateMessage, '${1}override val message: kotlin.String${2}')
    if ($corrected -cne $source) {
        [IO.File]::WriteAllText($binding, $corrected, [Text.UTF8Encoding]::new($false))
    }
    Write-Host "Generated Kotlin bindings: $binding"
} finally {
    Pop-Location
}
