param(
    [int]$Hosts = 500,
    [int]$ServicesPerHost = 10,
    [int]$DurationSec = 600,
    [int]$IntervalSec = 10,
    [int]$Concurrency = 64
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "Running RustMon stress test ($Hosts hosts, $($Hosts * $ServicesPerHost) services, ${DurationSec}s)..."
cargo run --release --offline --manifest-path "$Root\Cargo.toml" --example stress_load -p server -- `
    --hosts $Hosts `
    --services-per-host $ServicesPerHost `
    --duration-sec $DurationSec `
    --interval-sec $IntervalSec `
    --concurrency $Concurrency
