<div align="center">

<img src="assets/banner.png" alt="OryvexW+ Banner" width="100%" />

<br />

<img src="assets/icon.png" alt="OryvexW+ Icon" width="110" />

# OryvexW+

**High-Reliability Cloudflare WARP+ & Psiphon Anti-Censorship Proxy Engine**

[![Release](https://img.shields.io/github/v/release/TernuxPJ/OryvexWPlus?color=00d4ff&style=for-the-badge)](https://github.com/TernuxPJ/OryvexWPlus/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/TernuxPJ/OryvexWPlus/release.yml?style=for-the-badge)](https://github.com/TernuxPJ/OryvexWPlus/actions)
[![License](https://img.shields.io/github/license/TernuxPJ/OryvexWPlus?style=for-the-badge)](LICENSE)

</div>

---

## Highlights

- **Zero-Failure Multi-Endpoint Failover:** Automatically scans up to 6 clean Cloudflare WARP endpoints and rotates through endpoints and DPI bypass tricks (`t1`, `t2`, `t0`) with clean socket teardown and automatic rescan retries.
- **Fixed Connectivity Probe:** Uses `GET` with multi-URL fallbacks (`cp.cloudflare.com/generate_204`, `1.1.1.1/cdn-cgi/trace`, `connectivity.cloudflareclient.com/cdn-cgi/trace`) and a 15-second verification window — eliminating false-negative `connection test failed` exits.
- **Germany (`DE`) First-Class Psiphon Mode:** `--cfon` defaults directly to **`DE` (Germany)** with a 90-second tunnel handshake window and automatic cache directory creation.
- **10x Faster DPI-Bypass Scanner:** Optimized UDP noise burst timing and expanded Cloudflare WARP CIDR ranges (`162.159.192/193/195/198`, `188.114.96–99`, IPv6).
- **Redesigned Terminal UI:** Full ANSI color support on Windows, Linux, and macOS with a clean OryvexW+ banner, color-coded status badges, and a connected summary card displaying your active `SOCKS5` / `HTTP` proxy address.
- **Automated CI/CD:** Single-source `VERSION` sync, automatic semantic patch tagging, embedded Windows `.ico` icon, and multi-platform GitHub Releases (`Windows`, `Linux`, `macOS`).

---

## Quick Start

Download the latest archive for your platform from [**GitHub Releases**](https://github.com/TernuxPJ/OryvexWPlus/releases).

### 1. Germany (`DE`) Exit via WARP+ & Psiphon (Recommended)
```cmd
oryvexwplus.exe --cfon --country DE --scan
```

### 2. Fast WARP+ Direct Mode (SOCKS5 + HTTP on `127.0.0.1:8086`)
```cmd
oryvexwplus.exe --scan
```

### 3. WARP-in-WARP (`Gool`) Mode
```cmd
oryvexwplus.exe --gool --scan
```

### 4. Standalone Endpoint Scanner
```cmd
oryvexwplus-scan.exe
```

---

## CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--cfon` | `false` | Enable Psiphon over WARP mode |
| `--country` | `DE` | Psiphon exit country code (`DE`, `NL`, `GB`, `US`, `FR`, `CH`, `AT`, `SG`, `JP`, ...) |
| `--gool` | `false` | Enable WARP-in-WARP chained mode |
| `--scan` | `false` | Auto-scan clean WARP endpoints with automatic failover |
| `--rtt` | `1s` | Maximum acceptable RTT during scanning |
| `-b`, `--bind` | `127.0.0.1:8086` | Local proxy listen address |
| `-e`, `--endpoint` | random | Manual WARP endpoint (`ip:port`) |
| `-4` / `-6` | both | Restrict endpoint selection to IPv4 or IPv6 |
| `-k`, `--key` | — | Optional WARP+ license key |
| `--dns` | `1.1.1.1` | DNS server inside the tunnel |
| `--test-url` | `http://cp.cloudflare.com/generate_204` | Primary connectivity check URL |
| `-v`, `--verbose` | `false` | Enable verbose debug output |
| `version` | — | Print the synced OryvexW+ version |

---

## Building from Source

Requires **Go 1.24+**:

```bash
git clone https://github.com/TernuxPJ/OryvexWPlus.git
cd OryvexWPlus
go build -trimpath -ldflags "-s -w -checklinkname=0" -o oryvexwplus ./cmd/oryvexwplus
go build -trimpath -ldflags "-s -w -checklinkname=0" -o oryvexwplus-scan ./cmd/oryvexwplus-scan
```

---

## Credits & License

Built by **Oryvex** (`oryvexofficial`). Based on the open-source `warp-plus` WireGuard/Psiphon engine. Licensed under the [MIT License](LICENSE).
