# Workstation ws01: static IP on the lab NIC, DNS on the domain controller, join lab.local.
# Vagrant reboots afterwards. Safe to re-run (skips the join when already a domain member).
param(
  [string]$Ip = "10.77.77.30",
  [string]$Gateway = "10.77.77.1",
  [string]$Dns = "10.77.77.20",
  [string]$Mac = "52-54-00-77-77-30",
  [string]$Domain = "lab.local",
  [string]$JoinUser = "LAB\vagrant",
  [string]$JoinPassword = "vagrant"   # invented lab password (the box's default account)
)
$ErrorActionPreference = "Stop"

# No Windows Update, before anything else: on 7-8 Dec it grew this VM's disk by 5 GB overnight and
# filled the 30 GB pool, pausing the VM. Domain GPO LAB-Hardening keeps it off after the join.
foreach ($svc in "wuauserv", "UsoSvc") {
  Stop-Service $svc -Force -ErrorAction SilentlyContinue
  Set-Service $svc -StartupType Disabled -ErrorAction SilentlyContinue
}
$au = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
New-Item $au -Force | Out-Null
Set-ItemProperty $au NoAutoUpdate 1 -Type DWord

$nic = Get-NetAdapter | Where-Object MacAddress -eq $Mac
if (-not $nic) { throw "Lab NIC with MAC $Mac not found" }
if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $Ip -ErrorAction SilentlyContinue)) {
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $Ip -PrefixLength 24 | Out-Null
}
Rename-NetAdapter -Name $nic.Name -NewName "lab" -ErrorAction SilentlyContinue
Set-DnsClientServerAddress -InterfaceAlias "lab" -ServerAddresses @($Dns)
# Vagrant's management NIC: no DNS registration, no DNS servers (all names through the DC)
Get-NetAdapter | Where-Object MacAddress -ne $Mac | ForEach-Object {
  Set-DnsClient -InterfaceIndex $_.ifIndex -RegisterThisConnectionsAddress $false
  Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses
}

if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
  Write-Host "Already a member of $((Get-CimInstance Win32_ComputerSystem).Domain)"
  exit 0
}
# Wait until the domain answers (DC SRV records through its DNS)
for ($i = 0; $i -lt 30; $i++) {
  if (Resolve-DnsName "_ldap._tcp.dc._msdcs.$Domain" -Type SRV -ErrorAction SilentlyContinue) { break }
  Start-Sleep 10
}
$cred = New-Object System.Management.Automation.PSCredential($JoinUser, (ConvertTo-SecureString $JoinPassword -AsPlainText -Force))
Add-Computer -DomainName $Domain -Credential $cred -Force
Write-Host "Joined $Domain; Vagrant reboots the VM now"
