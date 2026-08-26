NIST_CSF_MAP = {
    "ssl": ["PR.DS-2 — Data-in-transit is protected", "PR.AC-1 — Identities/credentials managed (cert-based)"],
    "headers": ["PR.PT-3 — Least functionality / secure configuration", "PR.DS-2 — Data-in-transit is protected"],
    "ports": ["PR.AC-3 — Remote access is managed", "PR.PT-4 — Communications/control networks are protected"],
    "subdomains": ["ID.AM-3 — Organizational communication/data flows mapped", "DE.CM-8 — Vulnerability scans performed"],
}

ISO27001_MAP = {
    "ssl": ["A.8.24 — Use of cryptography", "A.5.15 — Access control"],
    "headers": ["A.8.9 — Configuration management", "A.8.26 — Application security requirements"],
    "ports": ["A.8.20 — Network security management", "A.8.16 — Monitoring activities"],
    "subdomains": ["A.5.9 — Inventory of information and other associated assets", "A.8.8 — Management of technical vulnerabilities"],
}

CATEGORY_LABELS = {
    "ssl": "SSL / TLS Configuration",
    "headers": "Security Headers",
    "ports": "Open Ports & Network Exposure",
    "subdomains": "Subdomain Attack Surface",
}


def map_compliance(category: str) -> dict:
    return {
        "nist_csf": NIST_CSF_MAP.get(category, []),
        "iso_27001": ISO27001_MAP.get(category, []),
    }


def full_compliance_mapping() -> dict:
    return {c: map_compliance(c) for c in CATEGORY_LABELS}
