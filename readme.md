# RiskLens

AI-powered cybersecurity risk posture analyzer. RiskLens scans a domain's
SSL/TLS certificate, HTTP security headers, common open ports, and
subdomains, then produces a weighted risk score, AI-driven remediation
guidance, and a compliance mapping (NIST CSF / ISO 27001) as an
executive-ready risk report.

## Features

- **Real authentication** — email/password accounts with hashed passwords
  (Flask-Login + Werkzeug's `generate_password_hash`), sessions, and
  per-user scan history.
- **SSL/TLS analysis** — expiry, protocol version, weak/deprecated TLS,
  self-signed/invalid certs.
- **Security header analysis** — HSTS, CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, server
  banner disclosure.
- **Port exposure check** — connects to a curated list of commonly
  scanned ports (80/443/22/21/23/445/3389/3306/5432/...) and flags
  high-risk ones left open.
- **Subdomain enumeration** — checks a curated wordlist (dev, staging,
  admin, api, vpn, backup, ...) via DNS resolution and flags sensitive
  exposures.
- **Weighted risk scoring** — 0–100 composite score across the four
  categories, mapped to Low/Medium/High/Critical.
- **AI remediation guidance** — calls the Anthropic API (if
  `ANTHROPIC_API_KEY` is set) to generate prioritized, business-ready
  remediation text per category; falls back to curated rule-based
  guidance if no key is configured, so the app always works.
- **Compliance mapping** — each finding category is mapped to relevant
  NIST Cybersecurity Framework and ISO 27001 Annex A controls.
- **Executive report** — a printable, shareable risk report per scan
  (use the "Print / Save as PDF" button in the browser).

## Important: scope and ethics

Only scan domains you own or are explicitly authorized to test. The
port scan and subdomain enumeration are read-only, connect-only checks
(no exploitation, no brute-forcing, no credentialed access) but running
them against systems you don't control may still violate acceptable-use
policies or law in some jurisdictions.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Optional: enable AI-generated remediation text
export ANTHROPIC_API_KEY="sk-ant-..."

# Optional but recommended in production: set a real secret key
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

python3 app.py
```

Then open **http://localhost:5000**, create an account, and enter a
domain to scan.

## Project structure

```
risklens/
├── app.py                  # Flask app: routes, auth, scan workflow
├── models.py                # User + ScanResult SQLAlchemy models
├── scanner.py                # SSL / headers / ports / subdomain checks
├── risk_engine.py            # Weighted risk scoring
├── compliance_mapping.py     # NIST CSF / ISO 27001 control mapping
├── ai_remediation.py         # AI + rule-based remediation guidance
├── requirements.txt
├── templates/
│   ├── base_auth.html        # Shared layout for login/register
│   ├── base_app.html         # Shared layout for authenticated pages
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html         # Scan form + scan history
│   └── report.html            # Executive risk report
├── static/css/style.css
└── instance/                  # SQLite database lives here (auto-created)
```

## Notes for production use

- Swap SQLite for Postgres/MySQL by changing `SQLALCHEMY_DATABASE_URI`
  in `app.py`.
- Put this behind HTTPS (it's ironic for a security tool not to be).
- Rate-limit `/scan` per user/IP if exposing this publicly — scanning
  is a network-abuse vector if left open.
- Consider running the actual network checks (ports/SSL/subdomains) in
  a background worker (e.g. Celery/RQ) rather than inline in the
  request, since a slow/unreachable target can make `/scan` take
  several seconds.
