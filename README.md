<p align="center">
  <img src="icon.png" width="120" alt="Netlattice">
</p>

<h1 align="center">Netlattice</h1>

<p align="center">A self-hosted network-connection monitor for your LAN — by <b>Caffeine Coders</b>.</p>

---

Netlattice maps what every PC on your network is talking to. Lightweight **Windows agents** report their connections to a central **Collector**, which draws the picture: a live dashboard, a network map, a service-dependency map, per-device website ratings, open-port tracking, a hardware/software inventory, and optional alerting to syslog or Pushover.

This repository holds the **Linux/Docker Collector** and its Unraid Community Applications template. The image is built automatically and published to this repository's GitHub Container Registry (GHCR).

## Install on Unraid (Community Applications)

Once this app is live in Community Applications:

1. Open the **Apps** tab on your Unraid server.
2. Search for **Netlattice**.
3. Click **Install**, set your ports and the config path, and apply.

That's it — Unraid pulls the ready-built image; there is nothing to compile.

The container exposes two ports:

| Port | Purpose |
|------|---------|
| `47800/tcp` | Agent reports (same wire protocol as the Windows collector) |
| `8080/tcp`  | Web UI |

Map `/config` to a persistent share (e.g. `/mnt/user/appdata/netlattice-collector`) — it holds the rating cache, your category overrides and saved state.

Point your Windows agents at the server's IP on port **47800**, then open the web UI on port **8080**.

## Software-exploit warnings (CISA KEV)

Turn on **Warn on exploited software** in Settings and the Collector checks every device's installed software against the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) feed (which decides *which* vulnerabilities matter — the ones being actively exploited) and the [NVD](https://nvd.nist.gov/) version ranges (which decide whether the *installed version* is actually below the fix). The Inventory page opens on a network-wide list of software that genuinely **needs upgrading**, each row showing the fixed version to move to; a fully-patched product doesn't appear. Each affected device's software list flags the items with the required action and the CVE id. An NVD API key (free, optional, in Settings) speeds up lookups; results are cached.

## Monitor the Unraid server itself

Optionally, the Collector can report on the machine it runs on — its connections, open ports, the processes behind them, and a hardware/OS inventory (CPU, RAM, disks, BIOS, network cards) — so your Unraid box appears as a device alongside your PCs. Turn on **Monitor this server** in the web UI (Settings) and keep the read-only **`/proc → /host/proc`** mapping that ships in the template. It's read-only: the container can read what the host is doing but cannot change anything.

## Put the agent on your PCs

The Collector only draws the picture — each Windows PC you want to watch needs the **Netlattice agent**, which reports to it. Grab it here:

➡️ **[agent/](agent/)** — download `netlattice-agent-3.0.5.zip`, then run `NetlatticeAgent.exe` on each PC and point it at your Collector's IP (port 47800). There's a background-service option for unattended machines too. Full instructions are in the [agent README](agent/README.md).

The Collector's web UI also has an **“Add a PC”** link in the top bar that brings you straight here.

## Install the template manually (without the store)

Download [`templates/netlattice-collector.xml`](templates/netlattice-collector.xml) and drop it into
`/boot/config/plugins/dockerMan/templates-user/` on your Unraid flash drive, then add the container from the Docker tab.

## Run it anywhere with Docker

```bash
docker run -d --name netlattice-collector \
  -p 47800:47800 -p 8080:8080 \
  -v /path/to/appdata/netlattice-collector:/config \
  ghcr.io/caffeinefuelledcoders/netlattice-collector:latest
```

## Build it yourself

The collector is a dependency-free .NET 8 application (no NuGet packages — everything comes from the base class library), so it builds offline.

```bash
cd collector
docker build -t netlattice-collector .
```

## How the image is published

Every push to `main` (and every `vX.Y.Z` tag) triggers the
[`docker-publish`](.github/workflows/docker-publish.yml) GitHub Action, which builds
the image and pushes it to `ghcr.io/caffeinefuelledcoders/netlattice-collector`
(`:latest` plus the version tag).

## Licence

[MIT](LICENSE) © 2026 Caffeine Coders (Dave Ayres).
