<p align="center">
  <img src="https://img.shields.io/badge/version-2.0-red?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/platform-Termux-black?style=for-the-badge&logo=android" alt="Termux">
  <img src="https://img.shields.io/badge/python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="License">
</p>

<h1 align="center">
  <code>DarkCrawler</code>
</h1>

<p align="center">
  <strong>Stable Tor Onion Crawler & Threat Intelligence Analyzer</strong><br>
  <sub>Built for ethical OSINT investigations on Termux</sub>
</p>

<p align="center">
  <code>python darkcrawler.py --url http://example.onion --depth 2 --pages 20</code>
</p>

---

## Overview

DarkCrawler is a command-line tool that crawls `.onion` sites through the Tor network, performs real-time threat analysis on page content, and generates structured threat intelligence reports. Designed from the ground up for Termux on Android.

## Features

- **Tor-Native Crawling** — Routes all traffic through Tor SOCKS5 proxy with automatic circuit renewal
- **Threat Detection** — Three-tier severity classification (high / medium / low) across 40+ keyword patterns
- **Marketplace Intelligence** — Identifies and categorizes dark web marketplace goods (drugs, weapons, fraud, digital goods, services)
- **Resilient Requests** — Exponential backoff retries, timeout handling, graceful `Ctrl+C` interruption with partial result saving
- **Dual Mode** — Interactive menu-driven UI or full CLI automation via flags
- **Rich Terminal UI** — Progress bars, color-coded output, and structured panels via `rich`
- **TXT Report Generation** — Executive summary + per-page threat breakdowns with content excerpts

## Installation

### Termux

```bash
# System packages
apt install -y tor python libxml2 libxslt clang python-lxml

# Python dependencies
pip install requests pysocks beautifulsoup4 lxml stem rich
```

### Start Tor

```bash
tor &
```

Tor must be running on `localhost:9050` before launching DarkCrawler.

## Usage

### Interactive Mode

```bash
python darkcrawler.py -i
```

Presents a menu to choose single URL or batch file input, set crawl depth, and configure limits.

### Single URL

```bash
python darkcrawler.py --url http://youronionaddress.onion --depth 3 --pages 50
```

### Batch Mode

```bash
python darkcrawler.py --list urls.txt --output report.txt
```

Where `urls.txt` contains one `.onion` URL per line (lines starting with `#` are ignored).

### Full Options

```
usage: darkcrawler.py [-i | --url URL | --list FILE | --version | --about]

options:
  -i, --interactive     Launch interactive menu
  --url URL             Single .onion URL
  --list FILE           File with list of URLs (one per line)
  --depth N             Max crawl depth (default: 3)
  --pages N             Max pages to fetch (default: 50)
  --output FILE         Output TXT file name (default: darkweb_threat_report.txt)
  --tor-password PASS   Tor control port password for circuit renewal
  --version             Show version and exit
  --about               Show about information and exit
```

## Output

Reports are saved as plain-text files with:

```
======================================================================
DARKWEB THREAT INTELLIGENCE REPORT
Generated: 2026-06-01 12:00:00
======================================================================

EXECUTIVE SUMMARY
----------------------------------------------------------------------
Total pages with threats : 12
High severity threats    : 3
Medium severity threats  : 5
Low severity threats     : 4

MARKETPLACE GOODS OVERVIEW
----------------------------------------------------------------------
Drugs           : 47 items
Digital Goods   : 23 items
Fraud           : 11 items
...
```

## How It Works

```
┌──────────────┐     ┌──────────┐     ┌────────────────┐
│  Tor Proxy   │────▶│  Crawler  │────▶│  Content       │
│  (SOCKS5)    │     │  Engine   │     │  Analyzer      │
└──────────────┘     └──────────┘     └────────────────┘
                           │                   │
                     ┌─────▼─────┐      ┌──────▼──────┐
                     │  Link     │      │  Threat     │
                     │  Extractor│      │  Reporter   │
                     └───────────┘      └─────────────┘
```

1. Connects to Tor via SOCKS5 proxy (`127.0.0.1:9050`)
2. Crawls pages up to configurable depth with BFS traversal
3. Extracts text content, strips scripts/styles
4. Scans for dangerous keywords across three severity tiers
5. Categorizes marketplace goods into 5 intelligence categories
6. Extracts and queues discovered `.onion` links for further crawling
7. Renews Tor circuit periodically to avoid fingerprinting
8. Generates a structured TXT threat report

## Configuration

Default values in `darkcrawler.py`:

| Parameter | Default | Description |
|---|---|---|
| `CRAWL_DELAY` | 7s | Delay between requests |
| `MAX_DEPTH` | 3 | Maximum link-following depth |
| `MAX_PAGES` | 50 | Maximum pages per site |
| `RETRY_COUNT` | 3 | Retries per failed request |
| `BACKOFF_FACTOR` | 4 | Exponential backoff multiplier |
| `RENEW_CIRCUIT_EVERY` | 5 | Pages between Tor circuit renewals |

## Requirements

- Python 3.8+
- Tor service running on `localhost:9050`
- Termux (or any Linux environment)

## Disclaimer

This tool is provided for **educational and authorized security research purposes only**. Use it only on systems you own or have explicit permission to test. The author assumes no liability for misuse.

## License

[MIT](LICENSE) -- Alienkrishn
