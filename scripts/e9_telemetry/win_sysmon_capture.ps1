<#
.SYNOPSIS
  SIGTRANS-AUDIT E9 Real Telemetry Capture Script (100% benign/non-destructive).
  Run in an elevated PowerShell prompt on a Windows 10/11 VM/PC with Sysmon installed.
  Outputs: C:\sigtrans_e9\sysmon_raw.json and C:\sigtrans_e9\powershell_raw.json
#>

$ErrorActionPreference = "Continue"
$OutDir = "C:\sigtrans_e9"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$StartTime = (Get-Date).AddSeconds(-2)
Write-Host "[*] Capture start time: $StartTime"

# 1. Benign Process Creation + CommandLine flags + EncodedCommand ("Write-Host 'sigtrans'")
cmd.exe /c powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACcAcwBpAGcAdAByAGEAbgBzACcA

# 2. Benign Whoami execution (for ParentImage / OriginalFileName / null-filter telemetry)
whoami.exe /all | Out-Null

# 3. Benign Multiline PowerShell ScriptBlock (EventID 4104 with newline \n)
$MultilineScript = @"
Write-Output 'sigtrans-line-1'
# -Properties TrustedForDelegation (benign comment for telemetry test)
Write-Output 'sigtrans-line-2'
"@
Invoke-Expression $MultilineScript | Out-Null

# 4. Benign Outbound TCP connection attempt (Sysmon EventID 3 with Initiated=true & DestinationIp)
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect("172.16.254.1", 443, $null, $null)
    $iar.AsyncWaitHandle.WaitOne(500) | Out-Null
    $tcp.Close()
} catch {}

# 5. Benign User Registry Write & Cleanup (Sysmon EventID 13)
reg.exe add "HKCU\Software\SigtransE9Test" /v "Probe" /t REG_SZ /d "C:\Windows\System32\cmd.exe" /f | Out-Null
reg.exe delete "HKCU\Software\SigtransE9Test" /f | Out-Null

# 6. Benign stub process for tunnel-like CLI / OriginalFileName telemetry (copies whoami to temp & runs --help)
$TmpBin = "$OutDir\sigtrans_probe.exe"
Copy-Item "C:\Windows\System32\whoami.exe" $TmpBin -Force
& $TmpBin /user | Out-Null
Remove-Item $TmpBin -Force -ErrorAction SilentlyContinue

Start-Sleep -Seconds 3

# Export raw Sysmon events + Sysmon version metadata
$SysmonSvc = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
@{
    captured_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    os_version = [System.Environment]::OSVersion.VersionString
    sysmon_service = ($SysmonSvc | Select-Object Name, Status)
} | ConvertTo-Json -Depth 4 | Set-Content "$OutDir\capture_meta.json" -Encoding UTF8

$SysmonEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    StartTime = $StartTime
} -ErrorAction SilentlyContinue | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        if ($d.Name) { $data[$d.Name] = $d.'#text' }
    }
    [PSCustomObject]@{
        EventID = $_.Id
        TimeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString("o")
        ProviderName = $_.ProviderName
        RecordId = $_.RecordId
        EventData = $data
    }
}
$SysmonEvents | ConvertTo-Json -Depth 6 | Set-Content "$OutDir\sysmon_raw.json" -Encoding UTF8

$PsEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-PowerShell/Operational"
    Id = 4104
    StartTime = $StartTime
} -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        EventID = $_.Id
        TimeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString("o")
        Message = $_.Message
    }
}
$PsEvents | ConvertTo-Json -Depth 4 | Set-Content "$OutDir\powershell_raw.json" -Encoding UTF8

Write-Host "[+] Exported Sysmon events: $($SysmonEvents.Count)"
Write-Host "[+] Exported PowerShell 4104 events: $($PsEvents.Count)"
Write-Host "[+] Copy the C:\sigtrans_e9\ folder back to IEEE_RP_2/data/real_telemetry/windows/"
