# Low-level: POST a payload file to dep-guard. Prefer send-cve.ps1 / send-eol.ps1 for demos.
# Usage:
#   .\demo\send-event.ps1 -Payload .\demo\payloads\cve-critical.json
#   .\demo\send-event.ps1 -Payload .\demo\payloads\eol-sqlalchemy.json -BaseUrl http://localhost:3000

param(
    [Parameter(Mandatory = $true)]
    [string]$Payload,
    [string]$BaseUrl = "http://localhost:3000"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Payload)) {
    Write-Error "Payload file not found: $Payload"
}

$json = Get-Content -LiteralPath $Payload -Raw -Encoding UTF8
$event = $json | ConvertFrom-Json

$label = if ($event.type -eq "CVE") { $event.cve_id } else { "$($event.package) EOL" }
$source = if ($event.source) { $event.source } else { "unknown" }

Write-Host ""
Write-Host "dep-guard webhook delivery" -ForegroundColor Cyan
Write-Host "  source   : $source"
Write-Host "  event    : $($event.type) - $label"
Write-Host "  package  : $($event.package)"
Write-Host "  endpoint : $BaseUrl/webhook"
Write-Host ""

try {
    $response = Invoke-RestMethod `
        -Uri "$BaseUrl/webhook" `
        -Method POST `
        -ContentType "application/json; charset=utf-8" `
        -Body $json

    Write-Host "Accepted (202)" -ForegroundColor Green
    Write-Host ($response | ConvertTo-Json -Compress)
    Write-Host ""
    Write-Host "Follow orchestration: docker compose logs -f" -ForegroundColor DarkGray
    Write-Host ""
}
catch {
    $status = $_.Exception.Response.StatusCode.value__
    if ($status) {
        Write-Host "Request failed (HTTP $status)" -ForegroundColor Red
        try {
            $reader = [System.IO.StreamReader]::new($_.Exception.Response.GetResponseStream())
            Write-Host $reader.ReadToEnd()
            $reader.Close()
        }
        catch {
            Write-Host $_.Exception.Message
        }
    }
    else {
        Write-Host "Request failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Is dep-guard running? Try: docker compose up" -ForegroundColor DarkGray
    }
    exit 1
}
