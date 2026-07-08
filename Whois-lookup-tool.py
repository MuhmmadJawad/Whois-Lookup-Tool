import re
import json
import socket
import datetime

import whois         
import requests       

def is_valid_ipv4(text: str) -> bool:
   
  
    parts = text.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def is_valid_domain(text: str) -> bool:
    
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
    return re.match(pattern, text) is not None


def sanitize_input(raw: str) -> str:
   
    raw = raw.strip().lower()
    raw = re.sub(r"^https?://", "", raw)   
    raw = raw.split("/")[0]                
    raw = raw.split("?")[0]               
    return raw

def format_date(value) -> str:
   
    if value is None:
        return "N/A"
   
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime.datetime):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    return str(value)


def days_until(value) -> str:
   
    if value is None:
        return ""
    if isinstance(value, list):
        value = value[0]
    if not isinstance(value, datetime.datetime):
        return ""
    delta = (value.replace(tzinfo=None) - datetime.datetime.utcnow()).days
    if delta > 0:
        return f"  ⟵  expires in {delta} days"
    return f"  ⟵  expired {abs(delta)} days ago"


def lookup_domain(domain: str, show_raw: bool = False) -> None:
    
    print(f"\n{'='*60}")
    print(f"  DOMAIN WHOIS LOOKUP  »  {domain}")
    print(f"{'='*60}")

    try:
        
        w = whois.whois(domain)

    except whois.WhoisError as exc:
        print(f"\n  [ERROR] WHOIS query failed: {exc}")
        print("  The domain may not be registered, or the TLD is unsupported.\n")
        return
    except Exception as exc:
        print(f"\n  [ERROR] Unexpected error: {exc}\n")
        return

   
    print("\n  ── Registration ──────────────────────────────────────────")

    
    registrar_domain = w.domain_name
    if isinstance(registrar_domain, list):
        registrar_domain = registrar_domain[0]
    print(f"  Domain Name    : {registrar_domain or domain}")

  
    print(f"  Registrar      : {w.registrar or 'N/A'}")

    
    print(f"  Registrar IANA : {w.registrar_iana_id or 'N/A'}")

   
    print("\n  ── Important Dates ───────────────────────────────────────")
    print(f"  Created        : {format_date(w.creation_date)}")
    print(f"  Updated        : {format_date(w.updated_date)}")
    exp_str = format_date(w.expiration_date)
    print(f"  Expires        : {exp_str}{days_until(w.expiration_date)}")

   
    print("\n  ── Registrant ────────────────────────────────────────────")
    print(f"  Name           : {w.name           or 'N/A (privacy protected)'}")
    print(f"  Organization   : {w.org            or 'N/A'}")
    print(f"  Country        : {w.country        or 'N/A'}")
    print(f"  State          : {w.state          or 'N/A'}")
    print(f"  City           : {w.city           or 'N/A'}")
    print(f"  Email          : {w.emails[0]      if w.emails else 'N/A'}")

    
    print("\n  ── Name Servers ──────────────────────────────────────────")
    ns_list = w.name_servers or []
    if ns_list:
        for ns in sorted(set(str(n).lower() for n in ns_list)):
            print(f"  {ns}")
    else:
        print("  N/A")

   
    print("\n  ── Security ──────────────────────────────────────────────")
    dnssec = w.dnssec or "unsigned"
    print(f"  DNSSEC         : {dnssec}")

   
    print("\n  ── Status ────────────────────────────────────────────────")
    statuses = w.status or []
    if isinstance(statuses, str):
        statuses = [statuses]
    for s in statuses:
        
        clean = s.split(" ")[0]
        print(f"  {clean}")

    
    if show_raw:
        print("\n  ── Raw parsed data ───────────────────────────────────────")
        raw_dict = {k: str(v) for k, v in w.items() if v}
        print(json.dumps(raw_dict, indent=4, default=str))

    print(f"\n{'='*60}\n")



RDAP_ENDPOINTS = [
    "https://rdap.arin.net/registry/ip/",   
    "https://rdap.db.ripe.net/ip/",           
    "https://rdap.apnic.net/ip/",             
    "https://rdap.lacnic.net/rdap/ip/",       
    "https://rdap.afrinic.net/rdap/ip/",      
]


IPAPI_FALLBACK = "https://ipapi.co/{ip}/json/"


def _rdap_query(ip: str) -> dict | None:
    
    for base_url in RDAP_ENDPOINTS:
        try:
            resp = requests.get(
                base_url + ip,
                timeout=8,                        
                headers={"Accept": "application/json"},
            )
            if resp.status_code == 200:
                return resp.json()                
        except requests.RequestException:
            continue                             
    return None


def _extract_vcard_field(entity: dict, field_name: str) -> str:
   
    try:
        props = entity.get("vcardArray", [None, []])[1]
        for prop in props:
            if prop[0] == field_name:
                val = prop[3]
                return ", ".join(val) if isinstance(val, list) else str(val)
    except (IndexError, TypeError):
        pass
    return "N/A"


def lookup_ip_rdap(ip: str, show_raw: bool = False) -> None:
   
    print(f"\n{'='*60}")
    print(f"  IP WHOIS LOOKUP  »  {ip}")
    print(f"{'='*60}")

    data = _rdap_query(ip)

    
    if data is None:
        print("\n  [INFO] RDAP registries unreachable – falling back to ipapi.co …")
        try:
            resp = requests.get(IPAPI_FALLBACK.format(ip=ip), timeout=8)
            resp.raise_for_status()
            f = resp.json()
        except Exception as exc:
            print(f"\n  [ERROR] All lookup methods failed: {exc}\n")
            return

        print("\n  ── Network (ipapi.co) ────────────────────────────────────")
        print(f"  IP Address     : {ip}")
        print(f"  Country        : {f.get('country_name','N/A')} ({f.get('country','N/A')})")
        print(f"  Region         : {f.get('region','N/A')}")
        print(f"  City           : {f.get('city','N/A')}")
        print(f"  Organization   : {f.get('org','N/A')}")
        print(f"  ASN            : {f.get('asn','N/A')}")
        print(f"  Timezone       : {f.get('timezone','N/A')}")
        print(f"  Latitude       : {f.get('latitude','N/A')}")
        print(f"  Longitude      : {f.get('longitude','N/A')}")
        print(f"\n{'='*60}\n")
        return

    
    entities = data.get("entities", [])

    
    def get_entity(role: str) -> dict | None:
        for e in entities:
            if role in e.get("roles", []):
                return e
        return None

    registrant = get_entity("registrant") or get_entity("administrative")
    abuse_ent  = get_entity("abuse")

    
    events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}

    def fmt_event(key: str) -> str:
        raw = events.get(key)
        if not raw:
            return "N/A"
        try:
            return datetime.datetime.fromisoformat(raw.replace("Z", "+00:00")) \
                          .strftime("%Y-%m-%d %H:%M UTC")
        except ValueError:
            return raw

   
    print("\n  ── Network Block ─────────────────────────────────────────")
    print(f"  IP Address     : {ip}")
    print(f"  Network Name   : {data.get('name','N/A')}")
    print(f"  IP Range Start : {data.get('startAddress','N/A')}")
    print(f"  IP Range End   : {data.get('endAddress','N/A')}")
    print(f"  CIDR           : {', '.join(c.get('v4prefix') or c.get('v6prefix','N/A') for c in data.get('cidr0_cidrs',[]))  if data.get('cidr0_cidrs') else 'N/A'}")
    print(f"  Type           : {data.get('type','N/A')}")
    print(f"  Country        : {data.get('country','N/A')}")
    print(f"  Parent Network : {data.get('parentHandle','N/A')}")

    print("\n  ── Organisation ──────────────────────────────────────────")
    if registrant:
        print(f"  Name           : {_extract_vcard_field(registrant,'fn')}")
        print(f"  Handle         : {registrant.get('handle','N/A')}")
    else:
        print("  N/A")

    print("\n  ── Dates ─────────────────────────────────────────────────")
    print(f"  Registered     : {fmt_event('registration')}")
    print(f"  Last Changed   : {fmt_event('last changed')}")

    print("\n  ── Abuse Contact ─────────────────────────────────────────")
    if abuse_ent:
        abuse_email = _extract_vcard_field(abuse_ent, "email")
        print(f"  Email          : {abuse_email}")
    else:
        print("  N/A (not listed in RDAP record)")

   
    statuses = data.get("status", [])
    print("\n  ── Status ────────────────────────────────────────────────")
    for s in statuses:
        print(f"  {s}")
    if not statuses:
        print("  N/A")

   
    if show_raw:
        print("\n  ── Raw RDAP response ─────────────────────────────────────")
        print(json.dumps(data, indent=4, default=str))

    print(f"\n{'='*60}\n")




def resolve_to_ip(hostname: str) -> str | None:
   
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None




def run_lookup(query: str, show_raw: bool = False) -> None:
   
    target = sanitize_input(query)

    if not target:
        print("[ERROR] Empty input. Please provide a domain or IP address.")
        return

    print(f"\n[*] Sanitized input : {target}")

    if is_valid_ipv4(target):
       
        print("[*] Detected       : IPv4 address")
        lookup_ip_rdap(target, show_raw=show_raw)

    elif is_valid_domain(target):
        
        print("[*] Detected       : Domain name")
        lookup_domain(target, show_raw=show_raw)

    else:
       
        print(f"[*] '{target}' is not a plain domain or IP; trying DNS resolution …")
        resolved = resolve_to_ip(target)
        if resolved:
            print(f"[*] Resolved to IP : {resolved}")
            lookup_ip_rdap(resolved, show_raw=show_raw)
        else:
            print(f"[ERROR] Could not resolve '{target}'. Check the input and try again.")



def interactive_mode() -> None:
   
    print("\n" + "="*60)
    print("  WHOIS LOOKUP TOOL  —  Interactive Mode")
    print("="*60)
    print("  Type a domain or IP address to look it up.")
    print("  Prefix with 'raw' to see the full API response.")
    print("  Type 'help' for usage, or 'quit' to exit.")
    print("="*60 + "\n")

    while True:
        try:
            user_input = input("whois> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[*] Exiting. Goodbye!")
            break

        if not user_input:
            continue

        if user_input.lower() in ("quit", "exit", "q"):
            print("[*] Exiting. Goodbye!")
            break

        if user_input.lower() == "help":
            print("""
  Usage
  -----
  google.com             → WHOIS lookup for a domain
  8.8.8.8                → WHOIS/RDAP lookup for an IPv4 address
  raw cloudflare.com     → Same lookup, with raw data appended
  quit                   → Exit the tool
""")
            continue

        # Check for 'raw' prefix
        show_raw = False
        if user_input.lower().startswith("raw "):
            show_raw = True
            user_input = user_input[4:].strip()

        run_lookup(user_input, show_raw=show_raw)



if __name__ == "__main__":
   
    interactive_mode()