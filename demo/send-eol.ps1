# Demo: SQLAlchemy 1.x out of support (endoflife.date-style feed).
# Usage: .\demo\send-eol.ps1 [-BaseUrl http://localhost:3000]

param(
    [string]$BaseUrl = "http://localhost:3000"
)

& "$PSScriptRoot/send-event.ps1" `
    -Payload (Join-Path $PSScriptRoot "payloads/eol-sqlalchemy.json") `
    -BaseUrl $BaseUrl
