<#
.SYNOPSIS
  Defender lab scan for sliver-ui implant artifacts.

.DESCRIPTION
  Updates signatures, runs an offline (ScanType 3) scan with remediation
  disabled so the verdict is visible instead of the file being quarantined, then
  prints the detections Defender recorded. Run this on a Windows VM with the
  target folder copied over — never on a production host.

.PARAMETER Path
  Folder (or file) holding the implants to scan. Default: C:\lab\artifacts

.PARAMETER OutFile
  JSON report path. Default: C:\lab\defender-report.json

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\defender-scan.ps1 -Path C:\lab\lite
#>
param(
  [string]$Path = 'C:\lab\artifacts',
  [string]$OutFile = 'C:\lab\defender-report.json'
)

$ErrorActionPreference = 'Stop'
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (-not (Test-Path $mp)) {
  throw "MpCmdRun.exe not found — is this a Defender-enabled Windows host?"
}
if (-not (Test-Path $Path)) {
  throw "path not found: $Path"
}

Write-Host "[defender] updating signatures..."
& $mp -SignatureUpdate | Out-Host

Write-Host "[defender] scanning $Path (offline scan, remediation disabled)"
$scanOutput = & $mp -Scan -ScanType 3 -File $Path -DisableRemediation 2>&1 | Out-String
Write-Host $scanOutput

$detections = @()
try {
  $detections = Get-MpThreatDetection |
    Sort-Object InitialDetectionTime -Descending |
    Select-Object -First 20 ThreatName, SeverityID, Resources, InitialDetectionTime
} catch {
  Write-Warning "Get-MpThreatDetection failed: $_"
}

$report = [ordered]@{
  generated  = (Get-Date).ToString('o')
  host       = $env:COMPUTERNAME
  signatures = (Get-MpComputerStatus).AntivirusSignatureVersion
  path       = $Path
  output     = $scanOutput
  detections = $detections
}
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutFile -Encoding UTF8
Write-Host "[defender] report written to $OutFile"
