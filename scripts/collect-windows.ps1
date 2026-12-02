<#
.SYNOPSIS
  Export a Windows host's security settings as JSON for vtl's Windows baseline check.
.DESCRIPTION
  Read-only. Run in an elevated PowerShell session on the host to assess:
    .\collect-windows.ps1 -OutFile .\ws-north-12.json
  Then on the analysis machine:
    python -m vtl assess-windows ws-north-12.json --run before
.NOTES
  Written for Windows PowerShell 5.1 and PowerShell 7. Syntax-checked with pwsh; the
  included sample exports are synthetic, not output from a real host.
#>
param([Parameter(Mandatory)] [string] $OutFile)

$ErrorActionPreference = 'Stop'

function Get-RegValue($Path, $Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

# Password and lockout policy from the local security policy export.
$inf = Join-Path $env:TEMP "vtl-secpol.inf"
secedit /export /cfg $inf /areas SECURITYPOLICY | Out-Null
$policy = @{}
foreach ($line in Get-Content $inf) {
    if ($line -match '^\s*(\w+)\s*=\s*(\S+)\s*$') { $policy[$Matches[1]] = $Matches[2] }
}
Remove-Item $inf -Force

$firewall = @{}
foreach ($p in Get-NetFirewallProfile) { $firewall[$p.Name] = [bool]$p.Enabled }

$defender = $null
try { $defender = Get-MpComputerStatus } catch { }

$bitlocker = $null
try { $bitlocker = (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString() } catch { }

$result = [ordered]@{
    host                    = $env:COMPUTERNAME
    os                      = (Get-CimInstance Win32_OperatingSystem).Caption
    collected_at            = (Get-Date).ToUniversalTime().ToString('o')
    min_password_length     = [int]$policy['MinimumPasswordLength']
    lockout_threshold       = [int]$policy['LockoutBadCount']
    guest_enabled           = [bool](Get-LocalUser -Name Guest).Enabled
    smb1_enabled            = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol
    firewall_enabled        = $firewall
    rdp_nla_required        = (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') -eq 1
    llmnr_disabled          = (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0
    defender_realtime       = if ($defender) { [bool]$defender.RealTimeProtectionEnabled } else { $null }
    bitlocker_os_protection = $bitlocker
}
$result | ConvertTo-Json -Depth 3 | Set-Content -Path $OutFile -Encoding UTF8
Write-Output "Wrote $OutFile"
