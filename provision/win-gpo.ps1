# Week 2: domain-wide policy through Group Policy (brief A9; instructor: "all policies by GPO").
# Two GPOs linked at the domain root, so the DC and every member (ws01) get the same settings:
#   LAB-Audit-Baseline  advanced audit policy (audit.csv) + force subcategories + command line in 4688
#   LAB-Hardening       PowerShell logging, LSASS as protected process (RunAsPPL), no automatic updates
# Run on the domain controller. Safe to re-run: settings are rewritten, the version is bumped.
param([string]$Only = "")   # "audit" or "hardening" to run one part
$ErrorActionPreference = "Stop"
Import-Module GroupPolicy, ActiveDirectory
$domainDn = (Get-ADDomain).DistinguishedName

# Client-side extensions (CSE): a GPO only applies the parts listed in gPCMachineExtensionNames
$cseRegistry = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
$cseAudit    = "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"

function Get-LinkedGpo([string]$Name, [string]$Comment) {
  $gpo = Get-GPO -Name $Name -ErrorAction SilentlyContinue
  if (-not $gpo) { $gpo = New-GPO -Name $Name -Comment $Comment }
  $linked = (Get-GPInheritance -Target $domainDn).GpoLinks | ForEach-Object DisplayName
  if ($linked -notcontains $Name) { New-GPLink -Guid $gpo.Id -Target $domainDn -LinkEnabled Yes | Out-Null }
  $gpo
}

function Set-Reg($Gpo, [string]$Key, [string]$Value, $Data, [string]$Type = "DWord") {
  Set-GPRegistryValue -Guid $Gpo.Id -Key $Key -ValueName $Value -Value $Data -Type $Type | Out-Null
}

# Add a CSE to the GPO and bump its computer version so clients notice the change
function Add-Cse($Gpo, [string]$Cse) {
  $id  = "{" + $Gpo.Id.ToString().ToUpper() + "}"
  $obj = Get-ADObject "CN=$id,CN=Policies,CN=System,$domainDn" -Properties gPCMachineExtensionNames, versionNumber
  $list = @([regex]::Matches([string]$obj.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object Value)
  if ($list -notcontains $Cse) { $list += $Cse }
  $names   = ($list | Sort-Object) -join ""
  $version = [int]$obj.versionNumber + 1          # low 16 bits = computer part
  Set-ADObject $obj -Replace @{ gPCMachineExtensionNames = $names; versionNumber = $version }
  $ini = "$env:SystemRoot\SYSVOL\domain\Policies\$id\GPT.INI"
  (Get-Content $ini) -replace '^Version=\d+', "Version=$version" | Set-Content $ini -Encoding ASCII
}

# --- 1. LAB-Audit-Baseline ---------------------------------------------------------------
if ($Only -in "", "audit") {
  $gpo = Get-LinkedGpo "LAB-Audit-Baseline" "Advanced audit policy for every domain host (Week 2, A9)"

  # Same list as win-telemetry.ps1, plus file share auditing (5140, 5145) and other account events
  # 1 = Success, 2 = Failure, 3 = Success and Failure
  $audit = [ordered]@{
    "Process Creation" = 1;                 "Process Termination" = 1
    "Logon" = 3;                            "Logoff" = 1
    "Special Logon" = 1;                    "Other Logon/Logoff Events" = 3
    "Account Lockout" = 2;                  "Credential Validation" = 3
    "Kerberos Authentication Service" = 3;  "Kerberos Service Ticket Operations" = 3
    "User Account Management" = 3;          "Security Group Management" = 1
    "Computer Account Management" = 1;      "Other Account Management Events" = 1
    "Directory Service Access" = 3;         "Directory Service Changes" = 1
    "File Share" = 3;                       "Detailed File Share" = 3
    "Other Object Access Events" = 1;       "Filtering Platform Connection" = 2
    "Security System Extension" = 1;        "Audit Policy Change" = 3
    "Authentication Policy Change" = 1;     "DPAPI Activity" = 3
  }
  $label = @{ 1 = "Success"; 2 = "Failure"; 3 = "Success and Failure" }

  # Subcategory GUIDs from auditpol itself (indented lines are subcategories, the rest categories)
  $guid = @{}
  foreach ($line in (auditpol /list /subcategory:* /v)) {
    if ($line -match '^\s{2}(\S.*?)\s+(\{[0-9A-Fa-f-]{36}\})\s*$') { $guid[$Matches[1]] = $Matches[2].ToUpper() }
  }

  $rows = @("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value")
  foreach ($name in $audit.Keys) {
    if (-not $guid.ContainsKey($name)) { throw "auditpol does not know the subcategory '$name'" }
    $v = $audit[$name]
    $rows += ",System,Audit $name,$($guid[$name]),$($label[$v]),,$v"
  }
  $id  = "{" + $gpo.Id.ToString().ToUpper() + "}"
  $dir = "$env:SystemRoot\SYSVOL\domain\Policies\$id\Machine\Microsoft\Windows NT\Audit"
  New-Item $dir -ItemType Directory -Force | Out-Null
  $rows | Set-Content "$dir\audit.csv" -Encoding ASCII

  # Subcategories win over the 9 legacy categories; 4688 carries the command line
  Set-Reg $gpo "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "SCENoApplyLegacyAuditPolicy" 1
  Set-Reg $gpo "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled" 1
  Add-Cse $gpo $cseAudit
  Write-Host "LAB-Audit-Baseline: $($audit.Count) subcategories in $dir\audit.csv"
}

# --- 2. LAB-Hardening --------------------------------------------------------------------
if ($Only -in "", "hardening") {
  $gpo = Get-LinkedGpo "LAB-Hardening" "PowerShell logging, LSA protection, no automatic updates (Week 2)"
  $ps = "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
  Set-Reg $gpo "$ps\ScriptBlockLogging" "EnableScriptBlockLogging" 1
  Set-Reg $gpo "$ps\ModuleLogging" "EnableModuleLogging" 1
  Set-Reg $gpo "$ps\ModuleLogging\ModuleNames" "*" "*" "String"
  Set-Reg $gpo "$ps\Transcription" "EnableTranscripting" 1
  Set-Reg $gpo "$ps\Transcription" "EnableInvocationHeader" 1
  Set-Reg $gpo "$ps\Transcription" "OutputDirectory" "C:\PowerShellTranscripts" "String"
  # LSASS as a protected process (takes effect after a reboot)
  Set-Reg $gpo "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL" 1
  # No automatic updates: ws01's disk filled up with them (lab only)
  Set-Reg $gpo "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "NoAutoUpdate" 1
  # Windows restarts the update service by itself (Update Medic), so also point it at an update
  # server that does not exist: nothing can be downloaded even when the service runs
  $wu = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
  Set-Reg $gpo $wu "WUServer" "http://127.0.0.1:8530" "String"
  Set-Reg $gpo $wu "WUStatusServer" "http://127.0.0.1:8530" "String"
  Set-Reg $gpo $wu "DoNotConnectToWindowsUpdateInternetLocations" 1
  Set-Reg $gpo "$wu\AU" "UseWUServer" 1
  Write-Host "LAB-Hardening: registry policies set"
}

# --- 3. Evidence ---------------------------------------------------------------------------
gpupdate /target:computer /force | Out-Null
Get-GPInheritance -Target $domainDn | Select-Object -ExpandProperty GpoLinks |
  Format-Table DisplayName, Enabled, Enforced, Order -AutoSize
gpresult /scope computer /r | Select-String "Applied Group Policy Objects" -Context 0, 6
auditpol /get /subcategory:"Detailed File Share,File Share,Directory Service Access,Logon"
