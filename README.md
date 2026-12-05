# IDOR Research Lab (behind a WAF)

A small, **intentionally vulnerable** Flask application used to study
Insecure Direct Object Reference (IDOR / Broken Access Control, OWASP A01),
placed behind an Apache2 reverse proxy with the ModSecurity WAF and OWASP Core
Rule Set (CRS). The repo contains the vulnerable app, a fixed version, and the
WAF configuration used to observe the traffic.

> ⚠️ For education only. The app contains a deliberate vulnerability, plaintext
> demo passwords and a hard-coded secret key. Flask binds to `127.0.0.1` only.
> Do not deploy it or expose it to a network.

## Architecture

```
Client (browser / curl)
   │  :80
   ▼
Apache2 + ModSecurity (OWASP CRS)   ← access.log, error.log, modsec_audit.log
   │  proxy_pass
   ▼
Flask + Flask-Login (127.0.0.1:5000)
   │
   ▼
in-memory dict of users and bills (no real database)
```

## Layout

| Path | Description |
|---|---|
| `vulnerable/app.py` | Lab app with the IDOR flaw in `/bill` |
| `fixed/app.py` | Same app with the ownership check added |
| `apache/idor-lab.conf` | Apache virtual host (reverse proxy to Flask) |
| `apache/security2.conf` | ModSecurity include config (without the duplicate CRS include) |
| `modsecurity/idor.conf` | Custom rule that logs requests with a `uid` parameter |
| `requirements.txt` | `flask`, `flask-login` |

## Setup

### Backend

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python vulnerable/app.py        # or: python fixed/app.py
```

Demo accounts (fake data): `uid=1 / alice123` and `uid=2 / bob123`.

### WAF (Apache2 + ModSecurity + CRS)

```bash
sudo apt update
sudo apt install apache2 libapache2-mod-security2 modsecurity-crs
sudo a2enmod security2 proxy proxy_http

# enable the engine (the recommended config ships in DetectionOnly mode)
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf

# reverse proxy site
sudo cp apache/idor-lab.conf /etc/apache2/sites-available/
sudo a2ensite idor-lab && sudo a2dissite 000-default

# custom rule: keep it directly in /etc/modsecurity/ so the *.conf include picks it up
sudo cp modsecurity/idor.conf /etc/modsecurity/idor.conf

sudo apache2ctl configtest && sudo systemctl reload apache2
```

If `apache2ctl configtest` reports `Found another rule with the same id`, the
CRS rules are included twice. Comment out the `rules/*.conf` include in
`/etc/apache2/mods-enabled/security2.conf` (see `apache/security2.conf`).
If you get the `AH00558` warning, add `ServerName localhost` to
`/etc/apache2/apache2.conf`.

Useful logs:

```bash
sudo tail -f /var/log/apache2/access.log
sudo tail -f /var/log/apache2/error.log
sudo tail -f /var/log/apache2/modsec_audit.log
```

For full auditing in the lab, set in `/etc/modsecurity/modsecurity.conf`:

```apache
SecAuditEngine On
SecAuditLog /var/log/apache2/modsec_audit.log
SecAuditLogParts ABIJDEFHZ
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
```

## Exploitation

1. Open `http://127.0.0.1/login` and sign in as alice (`UID=1`, `PWD=alice123`).
2. Click "view my bill": `/bill?uid=1`.
3. Change the URL to `/bill?uid=2`: bob's bill is returned. IDOR exploited.

The same with curl:

```bash
curl -c cookies.txt -d 'uid=1&pwd=alice123' http://127.0.0.1/login
curl -b cookies.txt 'http://127.0.0.1/bill?uid=2'   # 200, bob's bill
curl -b cookies.txt 'http://127.0.0.1/bill?uid=99'  # 404, id does not exist
```

The different status codes (`200` vs `404`) also let an attacker enumerate valid IDs.

## Why the WAF does not catch it

`@login_required` provides **authentication** ("who are you"), but the app never
performs **authorization** ("are you allowed to see this object"): it trusts the
`uid` from the query string and never compares it with the session user.
To the WAF this is a perfectly normal, well-formed request, and CRS rules are
signatures for attacks such as SQLi and XSS. IDOR requests therefore produce no CRS alert for the attack itself. The only
CRS hit they cause is the informational rule 920350 (numeric `Host` header),
which appears simply because the lab is addressed as `127.0.0.1` and is unrelated
to IDOR. That is why the custom rule in `modsecurity/idor.conf` is added to make
`uid` probing visible.

## The fix

`fixed/app.py` compares the requested `uid` with `current_user.id` from the
session and returns `403` otherwise. The check runs **before** the lookup, so
another user's id and a non-existent id give the same response and no longer
reveal which ids exist.

| Request (logged in as alice) | `vulnerable` | `fixed` |
|---|---|---|
| `/bill?uid=1` (own) | 200 | 200 |
| `/bill?uid=2` (bob's) | **200** | 403 |
| `/bill?uid=99` (missing) | 404 | 403 |

## Results

All requests go through the WAF on port 80, logged in as alice.

```bash
curl -sS -o /dev/null -c cookies.txt -d 'uid=1&pwd=alice123' http://127.0.0.1/login
for u in 1 2 99; do echo -n "uid=$u -> "; curl -s -o /dev/null -w '%{http_code}\n' -b cookies.txt "http://127.0.0.1/bill?uid=$u"; done
```

Vulnerable version (`python vulnerable/app.py`):

```
uid=1 -> 200
uid=2 -> 200      # another user's bill is returned
uid=99 -> 404     # reveals which ids do not exist
```

Fixed version (`python fixed/app.py`):

```
uid=1 -> 200
uid=2 -> 403
uid=99 -> 403
```

### What the WAF sees

A classic SQL injection payload is blocked by CRS before it reaches Flask:

```
$ curl -s -o /dev/null -w '%{http_code}\n' -b cookies.txt "http://127.0.0.1/bill?uid=2%27%20OR%20%271%27%3D%271"
403
```

Rule IDs recorded in `modsec_audit.log` during the tests: `942100` (SQL injection
detected), `949110` (inbound anomaly score exceeded, request blocked), `980130`
(anomaly score summary), `920350` (numeric `Host` header, informational) and the
custom `1000001`.

The IDOR requests themselves (`/bill?uid=2`) are not blocked or flagged by CRS.
They are visible only through the custom rule:

```
ModSecurity: Warning. Pattern match "^[0-9]+$" at ARGS:uid.
[file "/etc/modsecurity/idor.conf"] [line "5"] [id "1000001"]
[msg "IDOR probe: uid parameter accessed"] [tag "LAB/IDOR"] [uri "/bill"]
```

Note: a `403` can come from two places. With the fixed app, `uid=2` returns `403`
from Flask (authorization check); the SQLi payload returns `403` from ModSecurity
(rule `949110`). The logs tell them apart: only the ModSecurity block appears
in `modsec_audit.log` with a `949110` entry and never reaches the Flask log.

## Limitations

- Data lives in a Python dict, there is no real database.
- The WAF uses signature-based CRS rules and a single custom logging rule; it does
  not block IDOR, and rate limiting or anomaly detection is not part of this lab.
- Exploitation is a manual or scripted enumeration of `uid`; no timing attack
  is involved.

## References

- OWASP Top 10 A01:2021 – Broken Access Control
- OWASP Web Security Testing Guide – Testing for Insecure Direct Object References
- OWASP ModSecurity Core Rule Set
