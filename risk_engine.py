from datetime import datetime

CATEGORY_WEIGHTS = {
    "ssl": 25,
    "headers": 25,
    "ports": 30,
    "subdomains": 20,
}


def score_ssl(ssl_data: dict):
    if not ssl_data.get("reachable"):
        return 100, ["SSL/TLS endpoint unreachable on port 443 — HTTPS may not be enforced."]
    findings = []
    deductions = 0
    if ssl_data.get("expired"):
        deductions += 100
        findings.append("SSL certificate has EXPIRED.")
    elif ssl_data.get("expiring_soon"):
        deductions += 40
        findings.append(f"SSL certificate expires within 30 days ({ssl_data.get('days_until_expiry')} days left).")
    if ssl_data.get("weak_protocol"):
        deductions += 50
        findings.append(f"Weak or deprecated TLS protocol in use: {ssl_data.get('protocol')}.")
    if ssl_data.get("self_signed_or_invalid"):
        deductions += 70
        findings.append("Certificate is self-signed or fails validation.")
    if not findings:
        findings.append("Valid, properly configured SSL/TLS certificate found.")
    return min(deductions, 100), findings


def score_headers(headers_data: dict):
    if not headers_data.get("reachable"):
        return 100, ["Web server unreachable over HTTP/HTTPS."]
    missing = headers_data.get("missing", [])
    critical = {"Strict-Transport-Security", "Content-Security-Policy"}
    important = {"X-Frame-Options", "X-Content-Type-Options"}
    deductions = 0
    findings = []
    for h in missing:
        if h in critical:
            deductions += 20
            findings.append(f"Missing critical header: {h}.")
        elif h in important:
            deductions += 12
            findings.append(f"Missing recommended header: {h}.")
        else:
            deductions += 6
            findings.append(f"Missing header: {h}.")
    if headers_data.get("server_banner"):
        deductions += 8
        findings.append(f"Server banner discloses software/version: {headers_data['server_banner']}.")
    if not missing:
        findings.append("All recommended security headers are present.")
    return min(deductions, 100), findings


def score_ports(ports_data: dict):
    if "error" in ports_data:
        return 50, [ports_data["error"]]
    open_ports = ports_data.get("open_ports", [])
    deductions = 0
    findings = []
    for p in open_ports:
        if p["risky"]:
            deductions += 25
            findings.append(f"High-risk port open: {p['port']} ({p['service']}).")
        else:
            findings.append(f"Standard port open: {p['port']} ({p['service']}).")
    if not open_ports:
        findings.append("No commonly-scanned ports found open (may be firewalled).")
    return min(deductions, 100), findings


def score_subdomains(sub_data: dict):
    discovered = sub_data.get("discovered", [])
    deductions = 0
    findings = []
    sensitive_count = sum(1 for d in discovered if d.get("sensitive"))
    if sensitive_count:
        deductions += sensitive_count * 20
        findings.append(f"{sensitive_count} sensitive subdomain(s) exposed (dev/staging/admin/backup-type).")
    if len(discovered) > 8:
        deductions += 15
        findings.append(f"Large subdomain footprint discovered ({len(discovered)} subdomains) — expands attack surface.")
    if not discovered:
        findings.append("No common subdomains discovered via passive enumeration.")
    return min(deductions, 100), findings


def compute_risk(scan: dict) -> dict:
    ssl_score, ssl_findings = score_ssl(scan["ssl"])
    header_score, header_findings = score_headers(scan["headers"])
    port_score, port_findings = score_ports(scan["ports"])
    sub_score, sub_findings = score_subdomains(scan["subdomains"])

    category_scores = {
        "ssl": ssl_score,
        "headers": header_score,
        "ports": port_score,
        "subdomains": sub_score,
    }
    weighted_total = sum(category_scores[c] * CATEGORY_WEIGHTS[c] / 100 for c in CATEGORY_WEIGHTS)
    overall_risk_score = round(weighted_total, 1)  # 0 = best, 100 = worst

    if overall_risk_score >= 70:
        level = "Critical"
    elif overall_risk_score >= 45:
        level = "High"
    elif overall_risk_score >= 20:
        level = "Medium"
    else:
        level = "Low"

    return {
        "overall_score": overall_risk_score,
        "risk_level": level,
        "category_scores": category_scores,
        "category_weights": CATEGORY_WEIGHTS,
        "findings": {
            "ssl": ssl_findings,
            "headers": header_findings,
            "ports": port_findings,
            "subdomains": sub_findings,
        },
        "computed_at": datetime.utcnow().isoformat(),
    }
