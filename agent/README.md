# Netlattice Windows Agent

Install this on each Windows PC you want to watch, so it reports to your
Netlattice Collector (the Unraid / Docker container).

### Download

**[netlattice-agent-3.0.5.zip](netlattice-agent-3.0.5.zip)** — click, then **Download** (or *View raw*).

### Install (pick one, on each PC)

**Simplest — just run the Agent**
1. Unzip, and run **`NetlatticeAgent.exe`**.
2. Type your Collector's IP in **Collector IP** (port 47800), add the Key if you set one, click **Connect**.
3. To auto-start hidden in the tray: `NetlatticeAgent.exe --collector <server-ip> --tray` (add `--key yourkey` if used), then put a shortcut in `shell:startup`.

**Always-on service (office / unattended PCs)**
1. Keep `NetlatticeService.exe` next to `Install-NetlatticeService.ps1`.
2. In an **Administrator** PowerShell, in that folder:
   ```
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NetlatticeService.ps1 -Collector <server-ip>
   ```
   Add `-Key yourkey` if your Collector uses one. Remove with `.\Uninstall-NetlatticeService.ps1`.
   `DEPLOYMENT.txt` covers Intune / SCCM.

Agents use .NET Framework 4.8 (built into Windows 10/11) — nothing else to install.
You don't need the Windows collector; yours runs in Docker.
