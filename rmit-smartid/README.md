# RMIT Smart ID portal – Defence-in-Depth demo (COSC2539/2716 Assignment 2)

Assignment 1 proposed replacing printed RMIT Vietnam student cards (sold as fakes on
Shopee) with an Ed25519-signed QR code. This project builds the web system around that
QR code (student portal, security-desk dashboard, card printing, gate verification) and
shows that the system can still be broken even though the signature itself cannot.

The app is built twice from one code base:

- `create_app(secure=False)`: deliberately **vulnerable** build
- `create_app(secure=True)`: **hardened** build with six Defence-in-Depth layers

Student records come from the public UCI Student Performance dataset
(`dataset/student-mat.csv`, 395 rows; P. Cortez and A. Silva, 2008), the same data as
Assignment 1. It has no names or IDs, so `db.py` gives each row a synthetic RMIT number
`s3999001`–`s3999395` and a made-up Vietnamese name (fixed random seed, so every run is
identical). Cards of the 15 students with 3 past failures are marked `cancelled`, plus
s3999004, which the tests use; that makes 16 cancelled, 379 valid.

> **Ethics / safety:** all student data is fake. Run on `127.0.0.1` only.
> Never deploy the vulnerable build anywhere reachable by others.

## Attacks covered

| # | Attack | Endpoint | Fix (layers) |
|---|--------|----------|--------------|
| 1 | SQL injection | `GET /admin/students/search`, `POST /login` | role check, allow-list, parameterised SQL, read-only DB (2, 3, 5) |
| 2 | Stored XSS | `POST /reports`, `GET /security/dashboard` | auto-escaping, CSP, HttpOnly + SameSite cookies (2, 4) |
| 3 | OS command injection | `GET /cards/print` | student-number allow-list, no shell, path confinement (2, 3, 5) |
| 4 | Path traversal / IDOR | `GET /cards/<sno>/<file>`, `GET /qr/<sno>` | ownership check, filename allow-list, resolved-path check (2, 3, 5) |
| 5 | Credential stuffing | `POST /login` | per-IP throttle, account lockout, TOTP MFA, salted hashes, audit (1, 6) |
| 5b | MFA code guessing | `POST /login` | account lockout after 5 failures (1) |
| 6 | QR replay (novel) | `GET /qr/<sno>`, `POST /gate/verify` | 30-second signed QR + single-use nonce (6) |
| 7 | Mass assignment | `POST /profile/update` | field allow-list (`name` only) + name regex, reject unknown fields with 400, audit (2, 6) |
| 8 | CSRF | `GET` + `POST /cards/report-lost` | per-session token (`secrets.token_urlsafe(32)`, checked with `hmac.compare_digest`), SameSite=Strict cookie, audit (3, 4, 6) |
| + | Log tampering (novel) | `security/audit.py` | HMAC hash-chained audit log (6) |

## Project layout

```
app.py                  Flask app factory, both builds
db.py                   schema + seed data built from the UCI CSV
dataset/student-mat.csv UCI Student Performance data (395 rows)
security/validation.py  Layer 2 allow-lists
security/ratelimit.py   Layer 1 throttle + lockout
security/mfa.py         Layer 1 TOTP second factor (pyotp)
security/qrtoken.py     Ed25519 QR tokens: static (A1) vs short-lived single-use
security/audit.py       Layer 6 hash-chained audit log
tests/attack_suite.py   fires every payload at both builds
demo/evil.html          attacker page for the live CSRF demo
templates/, static/     demo web UI (home page, result pages)
```

## Run

```bash
pip install -r requirements.txt

# Reproduce the results tables (29 attack tests, both builds)
python -m tests.attack_suite

# Results for the report, in two notebooks (stop the web app first):
# 1. run_tests.ipynb  - runs the suite + 5 performance runs, saves raw data
# 2. analysis.ipynb   - reads that data, makes the tables and charts in results/

# Presentation demo: demo.ipynb runs each attack on both builds, side by side

# Run the app for a live demo (secure by default)
SECURE_MODE=0 python app.py   # vulnerable build on http://127.0.0.1:5000
SECURE_MODE=1 python app.py   # hardened build
```

Then open http://127.0.0.1:5000/ : the home page has a button for every attack.
Browsers get readable result pages; curl and the tests still get JSON.

Windows PowerShell: `$env:SECURE_MODE="0"; python app.py`

The card-print feature calls `cat` (a stand-in for a QR/card tool such as `qrencode`),
so on Windows run it in WSL or Git Bash.

## Test accounts (fake)

| Username | Password | Role |
|---|---|---|
| tran_anh | Sunflower#2024 | student s3999001 |
| le_bao | password123 | student s3999002 (weak, reused password) |
| nguyen_dung | Graduate#2025 | student s3999004 (card **cancelled**) |
| guard_01 | Gate!Saigon77 | security guard |

The hardened build also needs a 6-digit authenticator code in the `otp` form field.
Print the current code for each fake account with:

```bash
python -m security.mfa
```

Example: `curl -c jar -d username=guard_01 -d password='Gate!Saigon77' -d otp=123456 http://127.0.0.1:5000/login`

## Demo payloads (copy-paste)

```
SQLi    /admin/students/search?name=' OR '1'='1      (log in as guard_01 for the secure build)
XSS     POST /reports  body=<img src=x onerror=alert(1)>   then open /security/dashboard
CMDi    /cards/print?student=s3999001; echo PWNED #
Trav.   /cards/s3999001/../../server_secrets.txt     (log in as tran_anh first)
IDOR    /qr/s3999002                                  (as tran_anh: Bao's QR)
Replay  get /qr/s3999001, wait 30 s, POST /gate/verify token=<it>
Mass    POST /profile/update  name=Dung&status=valid   (as nguyen_dung)
CSRF    open http://127.0.0.1:8000/evil.html            (as tran_anh, see below)
```

### Demo: mass assignment (attack 7)

1. Log in as `nguyen_dung` (card cancelled). On the home page, section 7, click
   **try the gate** and then **Scan at gate**: *ENTRY DENIED - card not valid*.
2. Click **Update profile** on the form with the extra `status` field.
3. Back on the home page, try the gate again with a new QR code.
   - Vulnerable build: *ENTRY OK*. The cancelled card is active again, and no
     signature was forged.
   - Hardened build: *HTTP 400 Field(s) not allowed: status*. The card stays cancelled,
     and `mass_assignment_blocked` is written to `data/audit_secure.log`.

curl version: `curl -b jar -d name=Dung -d status=valid http://127.0.0.1:5000/profile/update`

### Demo: CSRF (attack 8)

1. In a second terminal, serve the attacker's page:
   ```bash
   cd demo && python3 -m http.server 8000
   ```
2. In the browser, open the portal at **http://127.0.0.1:5000** (use `127.0.0.1` both
   times, not `localhost`, or the cookie will not match) and sign in as `tran_anh`.
   Open **Report lost card page** to show the card is `valid`.
3. Open http://127.0.0.1:8000/evil.html ("free bubble tea"). After 1.5 s it posts a
   hidden form to `/cards/report-lost`, and the browser attaches the portal cookie.
   - Vulnerable build: *Card s3999001 reported lost and cancelled*. The student cannot
     enter the exam hall the next morning.
   - Hardened build: *HTTP 403 CSRF token missing or wrong*. The card stays valid, and
     `csrf_blocked` is written to the audit log.

Why the token is the main fix: port 8000 and port 5000 on the same host count as the
**same site**, so the browser still sends the cookie, even with `SameSite=Strict`. That
is why the hardened build only blocks this demo with the token. A real attacker's
website is a different site, and there `SameSite=Strict` would also stop the cookie.
SameSite is a second layer (defence in depth), not the only one.

## Results (from `tests/attack_suite.py`)

| | Vulnerable build | Hardened build |
|---|---|---|
| SQL injection (5) | 5 succeeded: `' OR '1'='1` dumps all 395 students; UNION dumps all 5 users with plaintext passwords | 0 |
| Stored XSS (4) | 4 | 0 |
| Command injection (6) | 6 | 0 |
| Path traversal / IDOR (5) | 5 | 0 |
| QR replay (2) | 2 | 0 |
| Credential stuffing (2) | 2: account taken at attempt 151 | 0: blocked by throttle (one IP) and by MFA (rotating IPs) |
| MFA code guessing (1) | 1: no MFA, password alone works | 0: account locks after 5 guesses |
| Mass assignment (2) | 2: cancelled card reactivated and gate entry granted; program changed to MBA | 0: HTTP 400, nothing changed |
| CSRF (2) | 2: card cancelled by a forged POST with no token or a wrong token | 0: HTTP 403, card stays valid |
| **Total** | **29 / 29** | **0 / 29** |

- Every legitimate-use check still works in the hardened build.
- Forged and cancelled QR codes were rejected by both builds (the A1 crypto holds).
- Audit log: edits and deletions detected at the exact line.
- Overhead (mean of 5 runs x 2000 searches, `run_tests.ipynb` + `analysis.ipynb`): vulnerable 0.890 ms, secure 1.141 ms, about +0.25 ms (+28%) per search. Measured on an Intel i7-9750H, 16 GB RAM, macOS 26.4, Python 3.14.3.

Residual risks: an attacker can lock a real user out by failing 5 logins on their
account (a denial of service on that one account), and a phished TOTP code can still be
relayed within its 30-second window. The CSRF token protects only "report lost card";
other state-changing forms (profile update, lost-card reports, logout) rely on
SameSite=Strict alone.

## Use of AI

I used Claude (Anthropic), through Claude Code in VS Code, during this project:

- **Code:** debugging and troubleshooting, and help writing parts of the code and
  project files based on my ideas.
- **Report and slides:** feedback on wording, code screenshots and the presentation
  slides.

I decided the scope, threats and design, and ran every test myself to check the results.

Anthropic (2026) *Claude Opus 5.5* [large language model], Anthropic, accessed December
2026, <https://www.anthropic.com/claude>.
