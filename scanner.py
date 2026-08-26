"""
RiskLens scanning engine.

All checks here are passive / connect-only checks against a single domain
the user provides (their own domain or one they're authorized to assess).
No exploitation, brute-forcing, or intrusive scanning is performed.
"""
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import dns.resolver

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

RISKY_PORTS = {21, 23, 445, 3389, 3306, 5432}

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "dev", "staging", "test", "api", "vpn", "admin", "portal",
    "remote", "cpanel", "autodiscover", "git", "jenkins", "db", "backup",
]

SENSITIVE_SUBDOMAIN_LABELS = {"dev", "staging", "test", "admin", "db", "backup", "jenkins", "git", "vpn", "remote"}


def clean_domain(raw: str) -> str:
    raw = raw.strip().lower()
    if raw.startswith("http://") or raw.startswith("https://"):
        raw = urlparse(raw).netloc
    return raw.split("/")[0].split(":")[0]


def check_ssl(domain: str, port: int = 443, timeout: float = 5.0) -> dict:
    result = {"reachable": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (not_after - datetime.now(timezone.utc)).days
                result.update({
                    "reachable": True,
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "not_after": not_after.isoformat(),
                    "days_until_expiry": days_left,
                    "protocol": protocol,
                    "cipher": cipher[0] if cipher else None,
                    "expired": days_left < 0,
                    "expiring_soon": 0 <= days_left <= 30,
                    "weak_protocol": protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"),
                    "self_signed_or_invalid": False,
                })
    except ssl.SSLCertVerificationError as e:
        result.update({"reachable": True, "verification_error": str(e), "self_signed_or_invalid": True})
    except Exception as e:  # noqa: BLE001
        result.update({"error": str(e)})
    return result


def check_security_headers(domain: str, timeout: float = 6.0) -> dict:
    headers_to_check = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    result = {"reachable": False, "present": {}, "missing": []}
    for scheme in ("https://", "http://"):
        try:
            resp = requests.get(f"{scheme}{domain}", timeout=timeout, allow_redirects=True)
            result["reachable"] = True
            result["status_code"] = resp.status_code
            result["final_url"] = resp.url
            for h in headers_to_check:
                if h in resp.headers:
                    result["present"][h] = resp.headers[h]
                else:
                    result["missing"].append(h)
            server = resp.headers.get("Server")
            if server:
                result["server_banner"] = server
            break
        except Exception as e:  # noqa: BLE001
            result["error"] = str(e)
            continue
    return result


def scan_ports(domain: str, ports: dict = None, timeout: float = 0.8) -> dict:
    ports = ports or COMMON_PORTS
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror as e:
        return {"error": f"DNS resolution failed: {e}"}

    open_ports = []
    for port, name in ports.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    open_ports.append({"port": port, "service": name, "risky": port in RISKY_PORTS})
        except Exception:  # noqa: BLE001
            continue
    return {"ip": ip, "open_ports": open_ports, "total_scanned": len(ports)}


def enumerate_subdomains(domain: str, timeout: float = 3.0) -> dict:
    found = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{domain}"
        try:
            answers = resolver.resolve(fqdn, "A")
            ips = [a.to_text() for a in answers]
            found.append({
                "subdomain": fqdn,
                "ips": ips,
                "sensitive": sub in SENSITIVE_SUBDOMAIN_LABELS,
            })
        except Exception:  # noqa: BLE001
            continue
    return {"discovered": found, "count": len(found)}


def run_full_scan(raw_domain: str) -> dict:
    domain = clean_domain(raw_domain)
    return {
        "domain": domain,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "ssl": check_ssl(domain),
        "headers": check_security_headers(domain),
        "ports": scan_ports(domain),
        "subdomains": enumerate_subdomains(domain),
    }
