import requests
import socket
import ipaddress
import json

try:
    # Suppress the InsecureRequestWarning noise from verify=False requests
    # in validate_origin_ips(); we intentionally skip cert validation there
    # since we're hitting a raw IP with a spoofed Host header.
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    pass


# Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4/).
# Used to filter out subdomains that still resolve to Cloudflare's own edge
# network, so we only flag IPs that look like a real, exposed origin server.
CLOUDFLARE_IPV4_RANGES = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]


def _is_cloudflare_ip(ip):
    """Returns True if the given IPv4 address falls inside a known
    Cloudflare range. Non-IPv4 or malformed input is treated as
    'not Cloudflare' so it still gets evaluated downstream."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False

    for cidr in CLOUDFLARE_IPV4_RANGES:
        if addr in ipaddress.ip_network(cidr):
            return True
    return False


def detect_waf(url):
    # We keep headers as a fallback, but rely on behavior now.
    waf_signatures = {
        "cloudflare": ["cloudflare", "cf-ray"],
        "akamai": ["akamai", "akamaighost"],
        "aws": ["awselb", "x-amz-cf-id"],
        "sucuri": ["x-sucuri-id", "sucuri"],
        "f5": ["big-ip", "f5"],
        "imperva": ["incapsula", "x-iinfo"]
    }

    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    payload = "<script>alert(1)</script>' OR 1=1 --"
    target_url = f"{url}?test={payload}"

    try:
        baseline = requests.get(url, headers=headers, timeout=5)
        attack = requests.get(target_url, headers=headers, timeout=5)
        
        detected_waf = "Unknown / Generic WAF"
        blocked = False

        # 1. Behavioral Detection (Status Codes)
        if attack.status_code in [403, 406, 429]:
            blocked = True
        elif attack.status_code == 200:
            # If the attack succeeded, there might be no WAF, or it's a very bad one.
            blocked = False

        # 2. Header Detection (Refine the WAF name)
        for waf_name, signatures in waf_signatures.items():
            for sig in signatures:
                for header_key, header_val in baseline.headers.items():
                    if sig in header_key.lower() or sig in header_val.lower():
                        detected_waf = waf_name
                        break

        # 3. Body Detection (Look for specific block page strings)
        attack_body = attack.text.lower()
        if "cloudflare" in attack_body and "attention required" in attack_body:
            detected_waf = "cloudflare"
            blocked = True
        elif "access denied" in attack_body and "incapsula" in attack_body:
            detected_waf = "imperva"
            blocked = True
        elif "request blocked" in attack_body and "akamai" in attack_body:
            detected_waf = "akamai"
            blocked = True

        return {
            "waf_detected": detected_waf if blocked or detected_waf != "Unknown / Generic WAF" else None,
            "blocked": blocked,
            "baseline_status": baseline.status_code,
            "attack_status": attack.status_code,
            "headers": dict(baseline.headers)
        }
    except requests.exceptions.RequestException as e:
        return {"error": str(e)}


def find_origin_ip(domain):
    domain = domain.replace("www.", "")
    print(f"[*] Searching for subdomains via HackerTarget for root domain: {domain}...")
    
    try:
        # HackerTarget free API for host search
        url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            data = response.text
            if "error" in data.lower() or "no records" in data.lower():
                print(f"[-] HackerTarget returned no records.")
                return []
                
            subdomains = set()
            for line in data.split("\n"):
                if line:
                    sub = line.split(",")[0].strip().lower()
                    if sub and "*" not in sub:
                        subdomains.add(sub)
            
            print(f"[+] Found {len(subdomains)} unique subdomains.")
            return list(subdomains)[:10] # Return the first 10
        else:
            print(f"[-] HackerTarget returned status code {response.status_code}")
    except Exception as e:
        print(f"[-] Error finding origin IPs: {e}")
        
    return []


def resolve_subdomains(subdomains):
    """
    Resolves each subdomain to an IPv4 address using socket.gethostbyname().
    Subdomains that fail to resolve (NXDOMAIN, timeout, etc.) are skipped.

    Returns a list of (subdomain, ip) tuples for everything that resolved.
    """
    resolved = []
    for sub in subdomains:
        try:
            ip = socket.gethostbyname(sub)
            resolved.append((sub, ip))
        except socket.gaierror:
            # Doesn't resolve — common for stale/decommissioned subdomains
            # pulled from HackerTarget's historical records. Not an error,
            # just skip it.
            continue
        except Exception as e:
            print(f"    [-] Unexpected error resolving {sub}: {e}")
            continue
    return resolved


def validate_origin_ips(domain, resolved_subdomains):
    """
    For every (subdomain, ip) pair that does NOT resolve to a known
    Cloudflare range, sends a direct GET request to that IP with the
    Host header spoofed to the original target domain. If the origin
    answers with a non-error status and the body doesn't look like a
    Cloudflare block/interstitial page, it's flagged as a likely
    exposed origin that bypasses the WAF/CDN layer in front of `domain`.

    Returns a list of dicts describing each confirmed exposed origin.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Host": domain,
    }

    findings = []
    seen_ips = set()

    for sub, ip in resolved_subdomains:
        if ip in seen_ips:
            continue
        seen_ips.add(ip)

        if _is_cloudflare_ip(ip):
            print(f"    [-] {sub} ({ip}) — Cloudflare IP range, skipping.")
            continue

        # Try plain HTTP first — avoids the guaranteed SSL mismatch
        # that happens when hitting a raw IP with a spoofed Host header.
        resp = None
        test_url = f"http://{ip}/"
        try:
            resp = requests.get(
                test_url,
                headers=headers,
                timeout=5,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException:
            # HTTP failed — try HTTPS as fallback (verify disabled since
            # cert won't match the raw IP).
            try:
                test_url = f"https://{ip}/"
                resp = requests.get(
                    test_url,
                    headers=headers,
                    timeout=5,
                    verify=False,
                    allow_redirects=False,
                )
            except requests.exceptions.RequestException as e:
                print(f"    [-] {sub} ({ip}) — unreachable: {e}")
                continue

        body = resp.text.lower()
        looks_like_cf_block_page = (
            "cloudflare" in body and
            ("attention required" in body or "checking your browser" in body)
        )

        if resp.status_code < 400 and not looks_like_cf_block_page:
            print(f"    [🔥] EXPOSED ORIGIN IP FOUND: {ip} (Bypasses WAF!) — via {sub}, status {resp.status_code}")
            findings.append({
                "subdomain": sub,
                "ip": ip,
                "status": resp.status_code,
                "url_used": test_url,
            })
        else:
            print(f"    [-] {sub} ({ip}) — status {resp.status_code}, not a confirmed origin.")

    return findings
