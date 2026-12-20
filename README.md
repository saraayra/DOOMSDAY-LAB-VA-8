# Disabling the Stheno Corporation Doomsday Device — VulnHub "Doomsday: 1" Walkthrough

**Author:** Sara Ayra
**Course:** IKB21403 / IKB21303 — Vulnerability Analysis, UniKL
**Target machine:** [Doomsday: 1](https://www.vulnhub.com/entry/doomsday-1,413/) (VulnHub)
**Due date:** 26/12/2026
**Status:** In progress — authentication bypass, data extraction and initial service enumeration complete; doomsday-device disable mechanism and flag retrieval still outstanding.

## 1. Objective

The goal of this lab is to compromise the "Doomsday: 1" VulnHub machine, disable the doomsday device(s) created by the fictional **Stheno Corporation**, and retrieve the flag from `http://192.168.56.105/flag.php`.

## 2. Lab Environment

| Component | Value |
|---|---|
| Attacker machine | Kali Linux (VirtualBox) |
| Target — Control Server | `192.168.56.105` (hostname: `stheno`) |
| Target — Doomsday Server | `192.168.56.107` / internal `10.50.150.x` segment (hostname: `HereBeICBMs`, firewalled by design) |
| Network | VirtualBox Host-Only Adapter (`192.168.56.0/24`) |

Both target VMs ("Doomsday CTF Control Server" and "Doomsday CTF Doomsday Server") must be powered on simultaneously, per the official challenge design. The attacker machine has no route to the `10.50.150.x` segment — this is confirmed intentional (see Section 6).

## 3. Reconnaissance

### 3.1 Port / Service Scanning

Full TCP port scan against the Control Server:

```
nmap -sV -p- 192.168.56.105
```

| Port | State | Service | Notes |
|---|---|---|---|
| 22/tcp | open | ssh | OpenSSH 7.9p1 Debian 10+deb10u1 |
| 80/tcp | open | http | Apache httpd 2.4.38 (Debian) |
| 110/tcp | open | pop3 | **Decoy/trap service — see Section 6.1** |
| 30109/tcp | open | unknown | Custom service, banner `"Verison Out Of Date"` — unresolved, see Section 6.2 |

### 3.2 Directory Enumeration

`gobuster` against `http://192.168.56.105/` (dirb common wordlist, extensions `php,txt,html`):

```
gobuster dir -u http://192.168.56.105 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html
```

| Path | Status | Notes |
|---|---|---|
| `/login/` | 301 | Stheno Corporation Login Portal |
| `/resources/` | 301 | Directory listing — fonts, logos, `countdown.js`, `earth.jpg`; flagged for further manual review (config/backup files not yet confirmed) |
| `/javascript/` | 301 | jQuery library only |
| `/phpmyadmin/` | 301 | phpMyAdmin instance present and responding (200 OK on probe) — valid MySQL credentials not yet found |
| `flag.php` | 200 | Returns `"CTF has not been completed yet, keep going and check back here later"` — confirms challenge is not yet solved |

### 3.3 Client-Side Analysis
- `countdown.js` implements a **client-side display only** countdown timer, reading an initial seconds value from a hidden form field (`#time`) and decrementing it locally for UX.
- The actual countdown value is **computed server-side** and injected into the page HTML on each load. The real "doomsday device" state is tracked server-side (PHP/MySQL), not alterable via client-side JavaScript manipulation.

## 4. Vulnerability: SQL Injection (Authentication Bypass)

**Endpoint:** `http://192.168.56.105/login/index.php`
**Parameter:** `username` (POST)

**Confirmed working payload:**
```
Username: ' OR '1'='1' #
Password: x
```

**Important fix:** an early attempt using the SQL comment terminator `-- ` (dash-dash-space) consistently failed — all boolean tests silently evaluated as false regardless of the actual truth value, because the trailing `-- ` was being trimmed somewhere in transit (likely the input field). Switching the comment terminator to `#` resolved this completely and is the terminator used throughout all payloads below.

This bypasses authentication and returns **"Account Type: Administrator"**, confirming the login query is vulnerable to SQL injection.

### 4.1 Behaviour of the Oracle
The application does not reflect raw query results back to the page. It performs a PHP-side string comparison and displays either **"Administrator"** or an error, depending on the matched account. This means:
- Classic UNION-based data extraction does not work, since nothing from the query is ever echoed directly.
- The vulnerability is exploitable only via **boolean-based blind SQL injection**.

### 4.2 Why `sqlmap` Fails to Auto-Detect This Injection
`sqlmap` was run with multiple configurations (`--technique=U`, `--technique=B` with `--level=5 --risk=3`) and failed to detect the injection in both modes. This application's oracle shape (a custom string-equality check, not raw row truthiness) falls outside `sqlmap`'s default heuristics — exploitation required a **custom, manually written boolean-based blind extraction script**.

### 4.3 The "Query Email" Injection Point
After bypassing login, the Administrator page exposes a **"Query Email"** feature. Initial DevTools inspection revealed:
- **Request:** `POST http://192.168.56.105/login/index.php`
- **Parameters:** `qUser` (injectable) and `search` (fixed value `Query Email`)
- **Critical discovery:** this endpoint is only reachable *after* authentication — an anonymous/session-less request simply returns the default pre-login form, ignoring `qUser` entirely. The extraction script therefore uses `requests.Session()`: it first POSTs the login bypass to establish an authenticated session cookie, then reuses that session for every subsequent `qUser` injection.
- **Oracle:** the response contains the string `"Displaying User Infomation"` when the injected condition is true, and an error message otherwise.

### 4.4 Custom Extraction Script (Python)

A binary-search character-extraction script was built incrementally (`extract.py`), using:
- `test_condition(payload)` — submits a `qUser` payload through the authenticated session and checks for the true-condition marker string.
- `find_character(position, subquery)` — binary search over `ASCII(SUBSTRING((subquery), position, 1))` to recover one character at a time (0–255 range).
- `extract_string(max_length, subquery)` — loops `find_character` across positions to recover a full string.

Example payload shape:
```sql
' OR ASCII(SUBSTRING((SELECT database()), 1, 1)) > 100 #
```

### 4.5 Extracted Data

| Item | Value |
|---|---|
| Database name | `users` |
| Table count | 1 |
| Table name | `users` |
| Columns | `username`, `password`, `accountType`, `email` |
| Row count | 8 |

**Account survey** (via `SELECT username/accountType FROM users LIMIT 1 OFFSET {i}`):

| # | Username | accountType | Notes |
|---|---|---|---|
| 0 | `SOP` | `-1` | Non-standard negative accountType — stands out from the normal 1/2 pattern, suspected elevated/special account; email field empty |
| 1 | `ella` | `2` | Regular user |
| 2–6 | *(5 more users)* | `2` | Regular users, not yet individually extracted |
| 7 | `admin` | `1` | Administrator; email `admin@stheno.org` |

**Password hashes extracted** (format: MD5, 32 hex chars — confirmed via `hashid`):

| Username | Hash | Cracking status |
|---|---|---|
| `admin` | `bf1a7aeafa06d484cc8629c2b29681b5` | **Not cracked.** Attempted: rockyou.txt (plain, via John the Ripper after hashcat failed on VM memory limits), rockyou.txt + `--rules`, themed wordlist (stheno/medusa/gorgon/doomsday/euryale + variants), Hydra online brute-force against POP3 (see 6.1 — inconclusive due to decoy behaviour) |
| `SOP` | `342156c488b0c89d77cbaf1072a2d429` | **Not cracked.** Same wordlists/rules attempted as above, plus an expanded SOP/doomsday-themed list (`sop`, `protocol`, `activate`, `deactivate`, `shutdown`, `override`, `failsafe`, `countdown`, etc.) |

### 4.6 Dead Ends Investigated
- The "Query Email" feature's page source contains no hidden links, comments, or additional controls — confirmed via View Page Source. Only the one `qUser` form exists.
- `/phpmyadmin/` is reachable but no valid MySQL credentials have been found yet. Attempted: `root`/blank, `root`/`root`, `root`/`toor`.
- A bookmark found in the attacker browser labelled **"Admin Dashboard"** pointed to `http://10.50.150.178/index.html` — unreachable from the Kali attacker network (`192.168.56.x`). This strongly suggests the Control Server is dual-homed (also connected to the `10.50.150.x` segment where the real device-control dashboard lives), and that reaching it requires either a pivot/SSRF through the Control Server itself or command execution on that host.

## 5. SSH (Port 22)

Host key for `192.168.56.105` was accepted (`ssh sop@192.168.56.105`), confirming the SSH daemon accepts connections. Password authentication has not yet been tested with a valid credential — the `SOP` account's cracked password (once found) is the natural candidate, since the username matches a Linux-style account name rather than a typical web-app username.

## 6. Other Services Investigated

### 6.1 Port 110 — POP3 "Trap" Service
`USER admin` returns `+OK`, suggesting a valid username. However, careful manual testing (one command at a time, confirming each response before sending the next) revealed:
```
USER admin
+OK
PASS <any value>
+OK
-ERR Auth Failed
```
The server briefly returns `+OK` after any password, then immediately kills the session with `-ERR Auth Failed`. This is a deliberate decoy: an automated Hydra brute-force run against this service reported "16 valid passwords found" for *every* password tried, because Hydra's success detection only saw the first `+OK` and didn't notice the follow-up rejection. **Conclusion: no password actually grants POP3 access; this service appears designed to waste attacker time and should be deprioritised.**

### 6.2 Port 30109 — Unidentified Custom Service
Connecting via `nc 192.168.56.105 30109` returns a single line, `"Verison Out Of Date"`, then the connection closes. Piping input immediately (`echo "help" | nc ...`) produces the same single-line response with no further interaction observed. Not yet resolved — possible leads not yet tried: longer connection timeouts (`nc -w`), raw byte/protocol fuzzing, or checking whether this port is only meaningful after another step unlocks it.

## 7. Evidence

Screenshots 1–9 below were captured during the initial reconnaissance and sqlmap-failure phase, before the custom extraction script was built:

**1. Initial attempt — network issue surfaces**
![Initial sqlmap network issue](screenshots/01-initial-sqlmap-network-issue.png)

**2. Both target VMs confirmed running**
![Both VMs running](screenshots/02-vm-list-both-running.png)

**3. Connectivity failure diagnosed**
![Ping host unreachable](screenshots/03-ping-host-unreachable.png)

**4. Directory enumeration results**
![Gobuster results](screenshots/04-gobuster-results.png)

**5. Network interface diagnosis**
![Network diagnosis](screenshots/05-network-diagnosis-ip-a.png)

**6. sqlmap UNION-based attempt — failed**
![sqlmap UNION fail](screenshots/06-sqlmap-union-fail.png)

**7. sqlmap boolean-blind attempt — failed**
![sqlmap boolean-blind fail](screenshots/07-sqlmap-boolean-blind-fail.png)

**8. phpMyAdmin discovered, credentials not yet found**
![phpMyAdmin access denied](screenshots/08-phpmyadmin-access-denied.png)

**9. Extraction script — draft structure**
![Extraction script draft](screenshots/09-extraction-script-draft.png)

The screenshots below were captured during this session, covering the SQL injection bypass, the custom extraction script's successful runs, port scanning, directory enumeration, and the POP3 decoy service:

**10. SQL injection authentication bypass — success**
Logging in with `' OR '1'='1' #` as the username returns "Account Type: Administrator".
![SQLi bypass success](screenshots/10-sqli-bypass-administrator.png)

**11. Full TCP port scan**
`nmap -sV -p- 192.168.56.105` showing ports 22 (SSH), 80 (HTTP), 110 (POP3), and 30109 (unidentified custom service).
![nmap full port scan](screenshots/11-nmap-full-port-scan.png)

**12. Extraction script — admin password hash recovered**
`extract.py` run output showing the binary-search extraction converging on the admin account's MD5 hash.
![Admin password hash extracted](screenshots/12-admin-password-hash-extracted.png)

**13. Account survey — SOP and ella usernames and accountType values**
Extraction output showing `SOP` (accountType `-1`) and `ella` (accountType `2`), from the `users` table row-by-row survey.
![Account survey](screenshots/13-account-survey-sop-ella.png)

**14. Extraction script — SOP password hash recovered**
`extract.py` run output showing the SOP account's MD5 hash extraction.
![SOP password hash extracted](screenshots/14-sop-password-hash-extracted.png)

**15. Port 30109 — custom service banner**
`nc 192.168.56.105 30109` returning the `"Verison Out Of Date"` banner before the connection closes.
![Port 30109 banner](screenshots/15-port-30109-banner.png)

**16. POP3 decoy behaviour confirmed**
Manual, one-line-at-a-time POP3 session showing `PASS test` returning `+OK` immediately followed by `-ERR Auth Failed`.
![POP3 decoy confirmed](screenshots/16-pop3-decoy-confirmed.png)

**17. Directory enumeration (this session) and SSH host key**
`gobuster` showing `flag.php`, `/phpmyadmin/`, `/resources/`, `/javascript/`, `/login/`, followed by the SSH host key prompt for `sop@192.168.56.105`.
![Gobuster results and SSH](screenshots/17-gobuster-new-results-ssh.png)

## 8. Tools Used

`nmap`, `gobuster`, `sqlmap`, `hydra`, `john` (John the Ripper), `hashcat`, `hashid`, `nc` (netcat), `ssh`, Firefox DevTools, a custom Python blind boolean-based SQL injection extraction script, manual testing throughout.

---
*This report documents reconnaissance and vulnerability analysis performed in a controlled, isolated lab environment (VirtualBox host-only network) for coursework purposes only.*
