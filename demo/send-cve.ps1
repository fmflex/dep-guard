# Demo: critical CVE (pyarrow) from NVD-style feed.
# Usage: .\demo\send-cve.ps1 [-BaseUrl http://localhost:3000]

param(
    [string]$BaseUrl = "http://localhost:3000"
)

& "$PSScriptRoot/send-event.ps1" `
    -Payload (Join-Path $PSScriptRoot "payloads/cve-critical.json") `
    -BaseUrl $BaseUrl
