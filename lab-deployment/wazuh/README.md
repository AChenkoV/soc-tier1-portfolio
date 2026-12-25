# Reproducible Wazuh SOC lab

This deploys the official Wazuh single-node stack (Manager, Indexer, Dashboard). The author's executed lab currently uses a Linux Mint 27 endpoint with a Wazuh 5.0.0 agent. The Windows/Sysmon enrollment workflow below is a separate documented extension and has not been validated on the author's machine.

## Requirements
Official minimum: 4 CPU cores, 8 GB RAM, 50 GB free disk. Install Docker Engine/Compose, Git, curl and OpenSSL. On Linux set vm.max_map_count to at least 262144. Use an isolated private lab network; never expose dashboard or agent ports to the public Internet.

## Deploy server
From repository root:
~~~bash
chmod +x lab-deployment/wazuh/deploy.sh
./lab-deployment/wazuh/deploy.sh
~~~
Enter the private/LAN IP of the Docker host reachable by the Windows VM (not localhost). The script clones the official Wazuh Docker v5.0.0 release, generates certificates and random credentials, and starts the official single-node stack.

Wait for all three services to become healthy:
~~~bash
cd lab-deployment/wazuh/runtime/wazuh-docker/single-node
docker compose ps
~~~
Dashboard: https://DOCKER_HOST_IP ; username admin. Retrieve the password locally from config/credentials/indexer.env. Never commit runtime/, passwords, certificates or tokens.

## Verified Linux endpoint (author's lab)

The following configuration was executed in the author's Linux Mint 27 (Ubuntu 26.04-based) lab:

- Wazuh Manager, Indexer, and Dashboard 5.0.0 running as a Docker Compose single-node deployment.
- Linux endpoint hostname: `soc-pc`; agent ID: `001`; agent version: `5.0.0`.
- Dashboard showed the endpoint as Active, and the local agent state reported `status='connected'`.
- Four successful sudo events were reviewed and documented in [SOC-001](../../cases/SOC-001-linux-sudo-activity/README.md).

Linux Mint is not listed as a distinct distribution in the Wazuh platform support matrix. This lab uses the Ubuntu 26.04 base and the package installed successfully, but that should not be represented as a separate vendor certification of Linux Mint support. The case documents only the observed lab behavior.

Never commit the generated runtime directory, credentials, certificates, enrollment tokens, or local configuration containing secrets.

## Enroll Windows endpoint
Create a short-lived one-use enrollment token on the Docker host:
~~~bash
docker compose exec wazuh.manager /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address DOCKER_HOST_IP --max-uses 1 --ttl 1h
~~~
On a Windows test VM, open PowerShell as Administrator and run:
~~~powershell
Set-ExecutionPolicy -Scope Process Bypass
.\lab-deployment\wazuh\install-windows-agent.ps1 -ManagerAddress DOCKER_HOST_IP -EnrollmentToken ONE_TIME_TOKEN
~~~
The script installs the pinned Wazuh agent, Microsoft Sysmon, and configures collection of Security and Sysmon Operational channels. Confirm the endpoint is Active in Dashboard > Agents management > Summary.

## Safe validation exercises
Only run these inside the disposable Windows VM:
1. Generate several failed sign-in attempts for a disposable local test account. Expected Windows Security event: 4625.
2. Sign in successfully to that disposable account. Expected event: 4624. Correlate timestamp, account, logon type and source context; 4624 alone is not proof of compromise.
3. Run a harmless process command: powershell.exe -NoProfile -Command "Get-Date; Get-Process | Select-Object -First 3". Expected Sysmon Event ID 1.
4. Create/modify a harmless test file in a monitored directory and review FIM telemetry.

## Evidence checklist
Capture genuine screenshots from your own running lab: (1) all three central containers healthy, (2) Windows agent Active, (3) 4625 event, (4) correlated 4624 event and analyst notes, (5) Sysmon Event ID 1 for the harmless command, (6) FIM change alert. Redact usernames, internal addresses, hostnames if sensitive, tokens, passwords and keys. Do not claim execution until you have run the lab.

## Stop / remove
Stop but retain data: docker compose down
Remove all lab data irreversibly: docker compose down -v

## Troubleshooting
Indexer unhealthy: check RAM and vm.max_map_count. Agent not enrolling: confirm TCP 1514/1515/1517 reachability on the private lab network and that the manager address matches the certificate SAN. Dashboard not ready: wait until all three services are healthy.

Official docs: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
Microsoft Sysmon: https://learn.microsoft.com/sysinternals/downloads/sysmon