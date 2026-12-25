[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$ManagerAddress,
 [Parameter(Mandatory=$true)][string]$EnrollmentToken,
 [string]$AgentVersion="5.0.0"
)
$ErrorActionPreference="Stop"
$ProgressPreference="SilentlyContinue"
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run PowerShell as Administrator." }
if ($ManagerAddress -in @("127.0.0.1","localhost","::1")) { throw "Use the Docker host IP reachable from this endpoint." }
$work=Join-Path $env:TEMP "soc-wazuh-lab"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$msi=Join-Path $work "wazuh-agent.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/5.x/windows/wazuh-agent-$AgentVersion-1.msi" -OutFile $msi -UseBasicParsing
$zip=Join-Path $work "Sysmon.zip"
$sysmonDir=Join-Path $work "Sysmon"
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $sysmonDir -Force
$sysmon=Join-Path $sysmonDir "Sysmon64.exe"
if (-not (Test-Path $sysmon)) { $sysmon=Join-Path $sysmonDir "Sysmon.exe" }
if (-not (Test-Path $sysmon)) { throw "Sysmon executable not found." }
$config=Join-Path $PSScriptRoot "sysmon-config.xml"
if (-not (Test-Path $config)) { throw "sysmon-config.xml missing." }
& $sysmon -accepteula -i $config
if ($LASTEXITCODE -ne 0) { throw "Sysmon installation failed." }
$args=@("/i",$msi,"/qn","WAZUH_MANAGER=$ManagerAddress","WAZUH_REGISTRATION_SERVER=$ManagerAddress","WAZUH_AGENT_NAME=$env:COMPUTERNAME","WAZUH_ENROLLMENT_TOKEN=$EnrollmentToken")
$p=Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
if ($p.ExitCode -notin @(0,3010)) { throw "Wazuh MSI failed: $($p.ExitCode)" }
$conf=Join-Path $env:ProgramFiles "ossec-agentossec.conf"
if (-not (Test-Path $conf)) { throw "Wazuh ossec.conf not found." }
[xml]$xml=Get-Content $conf
$root=$xml.SelectSingleNode("/ossec_config")
foreach ($channel in @("Microsoft-Windows-Sysmon/Operational","Security")) {
 $found=$false
 foreach ($node in $root.SelectNodes("localfile")) { if ($node.location -eq $channel) { $found=$true } }
 if (-not $found) {
  $lf=$xml.CreateElement("localfile")
  $loc=$xml.CreateElement("location"); $loc.InnerText=$channel
  $fmt=$xml.CreateElement("log_format"); $fmt.InnerText="eventchannel"
  [void]$lf.AppendChild($loc); [void]$lf.AppendChild($fmt); [void]$root.AppendChild($lf)
 }
}
$xml.Save($conf)
$svc=Get-Service WazuhSvc -ErrorAction SilentlyContinue
if ($null -eq $svc) { throw "WazuhSvc not installed." }
if ($svc.Status -eq "Running") { Restart-Service WazuhSvc -Force } else { Start-Service WazuhSvc }
Write-Host "Installed. Verify endpoint status is Active in Wazuh Dashboard."
Write-Warning "Never save the enrollment token in Git, screenshots, or shared logs."