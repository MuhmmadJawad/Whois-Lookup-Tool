# WHOIS Lookup Tool

A command-line tool for querying WHOIS and RDAP data for domain names and IPv4 addresses — directly from your terminal.

Type a domain or IP and get back structured registration data: registrar info, expiry dates, name servers, network blocks, ASN/organization details, and more. The tool auto-detects whether your input is a domain, an IP, or a full URL, and can also be imported as a module for use in your own scripts.

---

## Features

| Feature | Description |
|---|---|
| **Domain lookup** | Registrar, registration/expiry dates, name servers, DNSSEC, EPP status codes |
| **IP address lookup** | Network block, organization, country, ASN, abuse contact |
| **Smart input** | Accepts plain domains, IPs, or full pasted URLs |
| **Multi-registry** | Tries ARIN → RIPE → APNIC → LACNIC → AFRINIC → ipapi.co fallback |
| **Expiry warnings** | Shows "expires in X days" next to the expiry date |
| **Raw mode** | Dumps the full JSON / WHOIS response for debugging |
| **Interactive REPL** | Query multiple targets in one session |
| **Module-friendly** | Import and call lookup functions directly from other scripts |

---

## Requirements

- Python 3.10+
- Two third-party packages:
  - [`python-whois`](https://pypi.org/project/python-whois/)
  - [`requests`](https://pypi.org/project/requests/)

All other dependencies (`re`, `json`, `socket`, `datetime`) are part of the Python standard library.

### Installation

```bash
pip install python-whois requests
```

---

## Usage

Run the script to launch the interactive REPL:

```bash
python "Whois-lookup-tool.py"
```

```
============================================================
  WHOIS LOOKUP TOOL  —  Interactive Mode
============================================================
  Type a domain or IP address to look it up.
  Prefix with 'raw' to see the full API response.
  Type 'help' for usage, or 'quit' to exit.
============================================================

whois> google.com
whois> 8.8.8.8
whois> raw cloudflare.com
whois> quit
```

### REPL commands

| Command | Description |
|---|---|
| `<domain or IP>` | Perform a lookup, e.g. `google.com` or `8.8.8.8` |
| `raw <domain or IP>` | Perform a lookup and print the full raw response |
| `help` | Show usage instructions |
| `quit` / `exit` / `q` | Exit the tool |

The tool also accepts full URLs (e.g. `https://www.google.com/search?q=hi`) and strips them down to the bare domain automatically. If your input isn't a recognized domain or IP, it will attempt a DNS resolution and fall back to an IP lookup.

---

## Using it as a module

Every lookup function can be imported and called directly from your own Python scripts:

```python
from importlib import import_module

whois_tool = import_module("Whois-lookup-tool")

# Domain lookup
whois_tool.lookup_domain("example.com")

# IP lookup via RDAP
whois_tool.lookup_ip_rdap("8.8.8.8")

# Auto-detect input type (domain, IP, or URL) and dispatch
whois_tool.run_lookup("https://example.com", show_raw=True)
```

> Tip: rename `Whois-lookup-tool.py` to a valid module name (e.g. `whois_lookup_tool.py`) if you plan to import it regularly, since Python module names can't contain hyphens or spaces.

### Key functions

| Function | Purpose |
|---|---|
| `run_lookup(query, show_raw=False)` | Main entry point — sanitizes input and dispatches to the correct lookup |
| `lookup_domain(domain, show_raw=False)` | WHOIS lookup for a domain name |
| `lookup_ip_rdap(ip, show_raw=False)` | RDAP lookup for an IPv4 address |
| `resolve_to_ip(hostname)` | Resolves a hostname to an IP address |
| `sanitize_input(raw)` | Strips URL schemes, paths, and query strings from input |
| `is_valid_ipv4(text)` / `is_valid_domain(text)` | Input validators |

---

## How it works

- **Domains** are looked up using `python-whois`, which sends a raw WHOIS TCP query to the appropriate registry (determined by TLD) and parses the plain-text response.
- **IP addresses** are looked up via RDAP (Registration Data Access Protocol), the modern successor to WHOIS for IP space. The tool queries regional Internet registries in order — **ARIN → RIPE → APNIC → LACNIC → AFRINIC** — and falls back to the `ipapi.co` REST API (rate-limited to 1,000 requests/day) if none respond.
- **Hostnames** that aren't a bare domain or IP are resolved via DNS (`socket.gethostbyname`) before being routed to the IP lookup path.

---

## License

MIT License — free to use, modify, and distribute.
