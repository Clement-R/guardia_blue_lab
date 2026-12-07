# Route the VM's internet traffic through the lab network (detlab NAT, 10.77.77.1) instead of
# Vagrant's management network, so the sensor sees north-south traffic. The management NIC
# keeps its own subnet (WinRM from the host still works) but loses the default route preference.
param(
  [Parameter(Mandatory)][string]$Mac,
  [string]$Gateway = "10.77.77.1"
)
$ErrorActionPreference = "Stop"
$lab = Get-NetAdapter | Where-Object MacAddress -eq $Mac
if (-not $lab) { throw "Lab NIC with MAC $Mac not found" }

if (-not (Get-NetRoute -InterfaceIndex $lab.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)) {
  New-NetRoute -InterfaceIndex $lab.ifIndex -DestinationPrefix "0.0.0.0/0" -NextHop $Gateway -RouteMetric 1 | Out-Null
}
Set-NetIPInterface -InterfaceIndex $lab.ifIndex -InterfaceMetric 5
Get-NetAdapter | Where-Object MacAddress -ne $Mac | ForEach-Object {
  Set-NetIPInterface -InterfaceIndex $_.ifIndex -InterfaceMetric 500 -ErrorAction SilentlyContinue
}

# Evidence: the preferred default route and the path to the internet
Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } |
  Format-Table ifIndex, InterfaceAlias, NextHop, RouteMetric -AutoSize
Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -Last 1 | Format-Table InterfaceAlias, NextHop -AutoSize
