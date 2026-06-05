# HTTP/2 Bomb

**Unified HPACK Bomb + Window Stall Testing Framework**
**Created by Destiny Creates**

> Based on the MADBugs HTTP/2 Bomb research (2026) — a remote denial-of-service
> technique that chains two independently known HTTP/2 abuse patterns into a
> single, devastating memory exhaustion attack against most major web servers.

---

## ⚠️ Legal Disclaimer

This tool is provided for **authorized security testing only**.
You must have **explicit written permission** from the system owner before running
any test. Unauthorized use against systems you do not own is illegal and unethical.
The author accepts no liability for misuse.

---

## Overview

HTTP/2 Bomb exploits two features of the HTTP/2 protocol stack:

1. **HPACK Indexed Reference Bomb** — The attacker seeds the HPACK dynamic table
   with a single header entry, then emits thousands of 1-byte `0xbe` indexed
   references to it. The server allocates full bookkeeping memory for every
   decoded header. One wire byte becomes anywhere from **~62 to ~5,700 bytes**
   of server-side allocation depending on the target.

2. **HTTP/2 Window Stall** — The client advertises `INITIAL_WINDOW_SIZE=0` so
   the server can never finish sending its response and cannot free any of the
   memory it has allocated. The client then drip-feeds 1-byte `WINDOW_UPDATE`
   frames at an interval shorter than the server's send timeout, keeping every
   stream — and all its allocations — pinned indefinitely.

Neither technique is new in isolation. What this tool does is combine them into a
single, low-bandwidth, zero-dependency Python script that requires nothing but a
100 Mbps connection and can exhaust gigabytes of server memory in seconds.

---

## Supported Targets & Amplification

| Method    | Target                            | Technique                            | Amplification   |
|-----------|-----------------------------------|--------------------------------------|-----------------|
| `nginx`   | nginx ≤ 1.29.7                    | Tiny `a:` header indexed refs        | ~70:1           |
| `envoy`   | Envoy 1.37.2                      | Fat 4 KB cookie crumb indexed refs   | ~5,700:1        |
| `httpd`   | Apache httpd 2.4.67 (mod_http2)   | Empty cookie crumb quadratic merge   | ~4,000:1        |
| `iis`     | Microsoft IIS (Windows Server 2025)| Tiny `a:` header, 900-hdr cap       | ~68:1           |
| `pingora` | Cloudflare Pingora 0.8.0          | Tiny `a:` header, h2c or TLS        | ~62:1           |
| `all`     | All of the above                  | Sequential run of all five methods   | —               |

### Demonstrated impact

| Server         | Amplification | Result                  |
|----------------|---------------|-------------------------|
| Envoy 1.37.2   | ~5,700:1      | ~32 GB RAM in ~10 s     |
| Apache httpd   | ~4,000:1      | ~32 GB RAM in ~18 s     |
| nginx 1.29.7   | ~70:1         | ~32 GB RAM in ~45 s     |
| Microsoft IIS  | ~68:1         | ~64 GB RAM in ~45 s     |

---

## Requirements

- Python 3.8 or newer
- **Zero third-party dependencies** — uses only the Python standard library
  (`ssl`, `socket`, `struct`, `threading`, `argparse`)
- Target must have HTTP/2 enabled (ALPN `h2` for TLS, or cleartext `h2c`)

---

## Installation

```bash
git clone https://github.com/your-username/http2bomb.git
cd http2bomb
chmod +x http2bomb.py
```

No virtual environment or `pip install` required.

---

## Quick Start

```bash
# Interactive method selection (recommended for first use)
python3 http2bomb.py https://target.com

# Run a specific method
python3 http2bomb.py https://target.com --method nginx

# Run all five methods sequentially
python3 http2bomb.py https://target.com --method all

# Bare IP with port (TLS assumed)
python3 http2bomb.py 10.0.0.1:443 --method envoy

# Cleartext h2c (no TLS) — Pingora lab default
python3 http2bomb.py http://10.0.0.5:6145 --method pingora --h2c
```

---

## Usage

```
usage: http2bomb [-h] [--method {nginx,envoy,httpd,iis,pingora,all}]
                 [-n CONNECTIONS] [--streams STREAMS] [--hold HOLD]
                 [--drip-interval DRIP_INTERVAL] [--headers HEADERS]
                 [--refs REFS] [--cookie-size COOKIE_SIZE] [--path PATH]
                 [--verify] [--no-probe] [--h2c] [-v] [--no-banner]
                 [--no-preflight]
                 target
```

### Positional argument

| Argument | Description |
|----------|-------------|
| `target` | Target URL, IP, or hostname. Accepted formats: `https://host:port`, `http://host:port`, `host:port`, `192.168.1.1`, `[::1]:8443` |

### Method selection

| Flag | Description |
|------|-------------|
| `--method`, `-m` | Attack method: `nginx`, `envoy`, `httpd`, `iis`, `pingora`, or `all`. If omitted, an interactive numbered menu is shown. |

### Connection & stream parameters (all methods)

| Flag | Default | Description |
|------|---------|-------------|
| `-n`, `--connections` | `1` | Number of concurrent TCP connections to open |
| `--streams` | `128` | HTTP/2 streams per connection |
| `--hold` | `120` | Seconds to hold server memory via WINDOW_UPDATE drip |
| `--drip-interval` | `50` | Seconds between WINDOW_UPDATE drip pulses |

### nginx / iis / pingora parameters

| Flag | Default | Description |
|------|---------|-------------|
| `--headers` | `32000` | Number of HPACK indexed header references per stream. nginx cap: 32,768. IIS is automatically clamped to 900 (above 910 triggers `ENHANCE_YOUR_CALM`). |

### envoy / httpd cookie bomb parameters

| Flag | Default | Description |
|------|---------|-------------|
| `--refs` | `8192` | Number of HPACK indexed cookie-crumb references per stream |
| `--cookie-size` | `4058` | Cookie value size in bytes — envoy only (hard max: 4058 B to fit the 4096-byte HPACK dynamic table) |
| `--path` | `/missing` | HTTP request path — httpd only |

### IIS-specific flags

| Flag | Description |
|------|-------------|
| `--verify` | Run IIS encoding verification mode — probes the target at 10/100/500/900/910/1000/5000 headers to locate the `ENHANCE_YOUR_CALM` cutoff. Safe to run first; does not stall memory. |
| `--no-probe` | Disable the built-in accessibility probe (HTTP polling) that runs during IIS attacks |

### Transport / output flags

| Flag | Description |
|------|-------------|
| `--h2c` | Force cleartext HTTP/2 (h2c) — overrides TLS inferred from URL. Use for Pingora labs and plaintext setups. |
| `-v`, `--verbose` | Print per-connection progress (connect, handshake, drip count) |
| `--no-banner` | Suppress the ASCII banner on startup |
| `--no-preflight` | Skip the HTTP/2 pre-flight connectivity check |

---

## Method Reference

### `nginx` — Tiny `a:` header indexed reference bomb

Targets nginx ≤ 1.29.7. Seeds the HPACK dynamic table with a single
`("a", "")` entry then emits up to 32,000 × `0xbe` indexed references per stream.

Each wire byte causes nginx to allocate:
- 3 B in `state.pool` (name + value copy)
- 56 B in `r->pool` (`ngx_table_elt_t` via `ngx_list_push`)

With pool-block overhead (~1.17×), that is approximately **69 B per wire byte**.

**Fixed in:** nginx 1.29.8 via the `max_headers` directive (default: 1000).

```bash
# Single connection, 128 streams, ~280 MB server memory
python3 http2bomb.py 10.0.0.1:443 --method nginx

# 15 connections to OOM a 4 GB worker
python3 http2bomb.py 10.0.0.1:443 --method nginx -n 15 --streams 128

# Extended hold (1 hour)
python3 http2bomb.py 10.0.0.1:443 --method nginx -n 15 --hold 3600
```

---

### `envoy` — Fat 4 KB cookie crumb indexed reference bomb

Targets Envoy 1.37.2. Inserts one 4,058-byte cookie value into the HPACK
dynamic table (exactly filling the 4,096-byte table), then emits 8,192
indexed references per stream.

Envoy appends each cookie crumb into a growing buffer, so the final merged
cookie is `(refs + 1) × cookie_size` bytes long — a ~33 MB cookie from a
~12 KB wire payload per stream.

**Fix status:** Unpatched as of May 2026.

```bash
# Default: 1 conn, 128 streams, ~4 GB server memory estimate
python3 http2bomb.py 10.0.0.2:443 --method envoy

# Max single-stream blast
python3 http2bomb.py 10.0.0.2:443 --method envoy --refs 8192 --cookie-size 4058 --streams 1

# Scale up
python3 http2bomb.py 10.0.0.2:443 --method envoy -n 3 --streams 128 --hold 300
```

---

### `httpd` — Empty cookie crumb quadratic-merge bomb

Targets Apache httpd 2.4.67 (`mod_http2`). Inserts an **empty** cookie value
into the dynamic table then emits up to 4,091 indexed references per stream.

Apache rebuilds the entire merged cookie string on every new crumb, leaving
each previous copy live in memory until the stream closes. This produces
**quadratic growth**: `refs × (refs + 1)` bytes of allocations from a tiny
wire payload.

**Fixed in:** `mod_http2` v2.0.41 via cookie accounting against
`LimitRequestFields` (CVE-2026-49975).

```bash
# Default: 4,091 refs, ~16 MB per stream
python3 http2bomb.py 10.0.0.3:443 --method httpd

# Custom path and ref count
python3 http2bomb.py 10.0.0.3:443 --method httpd --refs 4091 --path /index.html

# Scale across connections and streams
python3 http2bomb.py 10.0.0.3:443 --method httpd -n 5 --streams 64 --hold 300
```

---

### `iis` — Tiny `a:` header bomb (900-header variant)

Targets Microsoft IIS on Windows Server 2025. IIS rejects requests with more
than ~910 headers via `RST_STREAM` with error code `ENHANCE_YOUR_CALM` (0xb),
so the bomb is capped at **900 headers per stream**.

Unlike the nginx/pingora variant, this method uses `:scheme: https`
(HPACK static table index **7**, not 6), which is required for IIS to accept
the request. Using index 6 results in `PROTOCOL_ERROR` for every stream.

Includes an optional **accessibility probe** that polls the target every 5 s
over HTTPS and records a denial-of-service timeline.

**Fix status:** Unpatched as of May 2026.

```bash
# Step 1: verify encoding and locate ENHANCE_YOUR_CALM threshold
python3 http2bomb.py 10.0.0.4:443 --method iis --verify

# Step 2: attack (preset for 8 GB server — run 5 processes in parallel)
python3 http2bomb.py 10.0.0.4:443 --method iis -n 2000 --streams 100 --hold 300

# Disable the HTTP polling probe
python3 http2bomb.py 10.0.0.4:443 --method iis -n 2000 --no-probe
```

**IIS verify output example:**
```
  Headers     Wire  Result
  --------  ------  ----------------------------------------
        10      22B  OK        ACCEPTED - HEADERS response received
       100     112B  OK        ACCEPTED - HEADERS response received
       500     512B  OK        ACCEPTED - HEADERS response received
       900     912B  OK        ACCEPTED - HEADERS response received
       910     922B  BLOCKED   RST_STREAM 0xb (ENHANCE_YOUR_CALM)
      1000    1012B  BLOCKED   RST_STREAM 0xb (ENHANCE_YOUR_CALM)
```

---

### `pingora` — Tiny `a:` header bomb (h2c or TLS)

Targets Cloudflare Pingora 0.8.0. Uses the same tiny `("a", "")` header bomb
as nginx. Pingora accounts each header as `name.len + value.len + 32` bytes
against a 16 MiB per-stream decoded-header-list cap, but the real RSS
amplification comes from Rust's `h2` crate `BytesMut` allocations.

Pingora's default lab setup uses **cleartext h2c** (no TLS) on port 6145.
For production targets use TLS via an `https://` URL.

**Fix status:** Unpatched as of May 2026.

```bash
# h2c cleartext lab (port 6145 default)
python3 http2bomb.py http://127.0.0.1:6145 --method pingora --h2c

# TLS production target
python3 http2bomb.py https://target.com --method pingora

# OOM a 2 GB lab container
python3 http2bomb.py http://127.0.0.1:6147 --method pingora --h2c --streams 2048 --headers 32000 --hold 5
```

---

### `all` — Run all five methods sequentially

Runs nginx → envoy → httpd → iis → pingora in order against the same target,
using whatever global parameters (`-n`, `--streams`, `--hold`, etc.) are set.
Useful for fingerprinting an unknown target to see which method lands.

```bash
python3 http2bomb.py https://target.com --method all -n 1 --streams 16 --hold 30
```

---

## Pre-flight Check

Unless `--no-preflight` is passed, the tool automatically performs a minimal
HTTP/2 handshake before the attack to confirm:

- The target port is reachable
- TLS negotiates ALPN `h2` (or h2c `SETTINGS` is exchanged)
- TLS version and cipher suite (informational)

If the pre-flight fails, the tool prints guidance and prompts whether to
continue anyway. This catches common misconfigurations (wrong port, HTTP/1.1
only, firewall block) before any bomb traffic is sent.

---

## How the Attack Executes (Three Phases)

```
Phase 1a — CONNECT
  Open all N connections in parallel threads (staggered 20 ms apart).
  Each connection: TCP → TLS (ALPN h2) → H2 preface → SETTINGS with
  INITIAL_WINDOW_SIZE=0 → ACK server SETTINGS.

Phase 1b — BOMB
  Send the HPACK bomb block across all streams on all connections
  simultaneously. Each stream gets a HEADERS frame (+ CONTINUATION if
  the block exceeds 16,384 B) with END_STREAM set, so the server starts
  building a response it can never send.

Phase 2  — HOLD
  Drip-feed 1-byte WINDOW_UPDATE frames (connection-level + per-stream)
  every `--drip-interval` seconds. This resets the server's send timeout,
  keeping every allocation alive for the full `--hold` duration.
  PING frames from the server are ACKed to keep connections alive.
```

---

## Target Format Examples

```bash
# HTTPS URL (TLS, port from URL)
python3 http2bomb.py https://target.com
python3 http2bomb.py https://target.com:8443

# HTTP URL (h2c cleartext)
python3 http2bomb.py http://target.com
python3 http2bomb.py http://target.com:8080

# IP + port (TLS assumed)
python3 http2bomb.py 10.0.0.1:443
python3 http2bomb.py 10.0.0.1:8443

# Bare IP (TLS, port 443)
python3 http2bomb.py 10.0.0.1

# IPv6
python3 http2bomb.py [::1]:8443

# Force cleartext on any target format
python3 http2bomb.py 10.0.0.1:80 --h2c
```

---

## Mitigations

If you are a **defender**, these are the fixes and workarounds:

| Server | Status | Fix |
|--------|--------|-----|
| **nginx** | ✅ Patched | Upgrade to 1.29.8+. Adds `max_headers` directive (default: 1000). If unable to upgrade, set `http2 off;` in config. |
| **Apache httpd** | ✅ Patched | Install `mod_http2` v2.0.41+ (CVE-2026-49975). Cookie crumbs now count against `LimitRequestFields`. If unable to upgrade, set `Protocols http/1.1` to disable HTTP/2. |
| **Envoy** | ❌ Unpatched (May 2026) | Disable HTTP/2 at the listener level, or front with a proxy that caps header count. |
| **Microsoft IIS** | ❌ Unpatched (May 2026) | Disable HTTP/2 via `netsh http add iplisten` or IIS config, or front with a patched proxy. |
| **Cloudflare Pingora** | ❌ Unpatched (May 2026) | Disable HTTP/2 or add a hard cap on header field count upstream. |

**General guidance:**
- Enforce both a *maximum decoded header size* **and** a *maximum header field count* (including `cookie` crumbs counted individually).
- Cap per-worker memory via cgroups or `ulimit -v` so a bombed worker is OOM-killed and respawns clean rather than dragging the whole machine into swap.
- Bound the lifetime of stalled streams regardless of `WINDOW_UPDATE` activity.

---

## CVE References

| CVE | Server | Description |
|-----|--------|-------------|
| CVE-2026-49975 | Apache httpd | Cookie crumb coalescing memory exhaustion in mod_http2 |
| CVE-2016-6581 | Multiple | Original HPACK Bomb (Cory Benfield, 2016) |
| CVE-2025-53020 | Apache httpd | ~4000x HPACK amplification (Gal Bar Nahum, 2025) |

---

## Technical Background

The HPACK specification (RFC 7541 §7.3) acknowledges memory exhaustion as a
threat and considers the matter handled by bounding the dynamic table via
`SETTINGS_HEADER_TABLE_SIZE`. This is insufficient for two reasons:

1. **The amplification does not come from value size.** The classic bomb inserts
   a large value and references it. Modern servers cap total decoded header size,
   so that approach is mostly mitigated. This tool goes the other way: the header
   value is *empty* or tiny. The amplification comes entirely from the per-entry
   bookkeeping the server allocates around it — memory that decoded-size limits
   never account for.

2. **Ratio alone is not the threat.** A 70:1 amplifier is harmless if the memory
   is freed when the request completes. The Window Stall converts the amplifier
   into a sustained hold: the server's response is blocked forever (from its
   perspective), so every allocated byte stays live until the attacker closes
   the connection or the hold time expires.

For `cookie`-based bypasses (Envoy, httpd): RFC 9113 §8.2.3 explicitly permits
splitting the Cookie header into one crumb per HTTP/2 header field, and the
affected servers were not counting crumbs against their header-count limits.

---

## Project Structure

```
http2bomb/
├── http2bomb.py          # Main tool — all five methods in one file
├── README.md             # This file
└── publications-main/
    └── MADBugs/
        └── http2-bomb/   # Original per-server PoC scripts and Docker labs
            ├── nginx/
            ├── envoy/
            ├── httpd/
            ├── microsoft-iis/
            └── pingora/
```

---

## Credits

- **Destiny Creates** — tool author, unified framework
- **Quang Luong** — original exploit discovery (MADBugs / Califio)
- **Jun Rong, Duc Phan** — cross-server confirmation (MADBugs / Califio)
- **Cory Benfield** — coined "HPACK Bomb" (CVE-2016-6581, 2016)
- **Gal Bar Nahum** — CVE-2025-53020 Apache httpd amplification research

---

## License

For educational and authorized security research purposes only.
See individual file headers for per-file licensing notes.
