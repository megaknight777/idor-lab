# IDOR Research Lab

A small, **intentionally vulnerable** Flask application for studying
Insecure Direct Object Reference (IDOR / Broken Access Control, OWASP A01),
together with a fixed version and a comparison of the two.

> ⚠️ For education only. The app contains a deliberate vulnerability, plaintext
> demo passwords and a hard-coded secret key. It binds to `127.0.0.1` only.
> Do not deploy it or expose it to a network.

## Layout

| Path | Description |
|---|---|
| `vulnerable/app.py` | Lab app with the IDOR flaw in `/bill` |
| `fixed/app.py` | Same app with the ownership check added |
| `requirements.txt` | `flask`, `flask-login` |

## Run

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python vulnerable/app.py        # or: python fixed/app.py
```

The app listens on <http://127.0.0.1:5000>. Demo accounts (fake data):
`uid=1 / alice123` and `uid=2 / bob123`.

## The vulnerability

`/bill?uid=<id>` is protected by `@login_required`, so only authenticated users
can call it. But it never checks that the requested `uid` belongs to the
logged-in user. Any authenticated user can read any other user's bill by
changing one query parameter. This is authentication without authorization.

Reproduce (logged in as alice, requesting bob's bill):

```bash
curl -c jar -d 'uid=1&pwd=alice123' http://127.0.0.1:5000/login
curl -b jar 'http://127.0.0.1:5000/bill?uid=2'   # 200, returns bob's bill
curl -b jar 'http://127.0.0.1:5000/bill?uid=99'  # 404 for a non-existent id
```

The different status codes (`200` for an existing id, `404` for a missing one)
also let an attacker enumerate valid IDs.

## The fix

`fixed/app.py` compares the requested `uid` with `current_user.id` from the
session and returns `403` otherwise. The check runs **before** the database
lookup, so another user's id and a non-existent id give the same response and
no longer reveal which ids exist.

| Request (logged in as alice) | `vulnerable` | `fixed` |
|---|---|---|
| `/bill?uid=1` (own) | 200 | 200 |
| `/bill?uid=2` (bob's) | **200** | 403 |
| `/bill?uid=99` (missing) | 404 | 403 |

## References

- OWASP Top 10 A01:2021 – Broken Access Control
- OWASP Web Security Testing Guide – Testing for Insecure Direct Object References
