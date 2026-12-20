# Disabling the Stheno Corporation Doomsday Device — VulnHub "Doomsday: 1" Walkthrough

**Author:** Sara Ayra
**Course:** IKB21403 / IKB21303 — Vulnerability Analysis, UniKL
**Target machine:** [Doomsday: 1](https://www.vulnhub.com/entry/doomsday-1,413/) (VulnHub)
**Due date:** 26/12/2026

## 1. Objective

The goal of this lab is to compromise the "Doomsday: 1" VulnHub machine, disable the doomsday device(s) created by the fictional **Stheno Corporation**, and retrieve the flag from `http://192.168.56.105/flag.php`.

## 2. Lab Environment

| Component | Value |
|---|---|
| Attacker machine | Kali Linux (VirtualBox) |
| Target — Control Server | `192.168.56.105` (hostname: `stheno`) |
| Target — Doomsday Server | `192.168.56.107` (hostname: `HereBeICBMs`, firewalled by design) |
| Network | VirtualBox Host-Only Adapter |

Both target VMs must be powered on simultaneously, per the official challenge design — the Doomsday Server is intentionally unreachable directly and is only relevant to the Control Server's internal logic.

## 3. Reconnaissance

### 3.1 Port / Service Scanning
- Full-port `nmap` scans were run against both `.105` and `.107`.
- `.105` exposes a web application (Apache 2.4.38 on Debian, PHP).
- `.107` is confirmed unreachable from the attacker network, consistent with the challenge's documented design.

### 3.2 Directory Enumeration
`gobuster` scans (dirbuster medium wordlist + a custom theme-targeted wordlist) against `http://192.168.56.105/` identified:

| Path | Status | Notes |
|---|---|---|
| `/login/` | 200 | Stheno Corporation Login Portal |
| `/resources/` | 301 | Directory listing exposed — fonts, logos, `countdown.js`, `earth.jpg` |
| `/javascript/` | 301 | Listing forbidden (403); `jquery/` subfolder confirmed, contains stock jQuery library only |
| `/phpmyadmin/` | 301 | phpMyAdmin instance present |
| `flag.php` | 200 | Flag endpoint (not yet retrievable — see Section 5) |

A broad wordlist targeting admin/CTF-themed terms (`admin`, `dashboard`, `panel`, `control`, `api`, `config`, `backup`, `db`, `database`, `launch`, `device(s)`, `disable`, `disarm`, `status`, `countdown`, `icbm`, `stheno`) returned **no additional hits** at the web root.

### 3.3 Client-Side Analysis
- `countdown.js` implements a **client-side display only** countdown timer. It reads an initial seconds value from a hidden form field (`#time`) and decrements it locally for UX.
- Viewing the homepage source confirmed the actual countdown value is **computed server-side** and injected into the page HTML on each load (e.g. `<input id="time" type="hidden" name="time" value="20949">`). This means the real "doomsday device" state is tracked server-side (likely in PHP/MySQL), not something that can be altered by manipulating client-side JavaScript.

## 4. Vulnerability: SQL Injection (Authentication Bypass)

**Endpoint:** `http://192.168.56.105/login/index.php`
**Parameter:** `username` (POST)

**Confirmed payload:**
```
Username: ' OR '1'='1' -- 
Password: x
```

This bypasses authentication and returns **"Account Type: Administrator"**, confirming the login query is vulnerable to SQL injection.

### 4.1 Behaviour of the Oracle
The application does not reflect raw query results back to the page. Instead, it performs a PHP-side string comparison against the literal value `'admin'` and displays either **"Administrator"** or **"Unknown"** accordingly. This means:
- Classic UNION-based data extraction (reflecting arbitrary query output) **does not work**, since nothing from the query is ever echoed directly.
- The vulnerability is exploitable only via **boolean-based blind SQL injection** — the response changes shape ("Administrator" vs. not) depending on whether an injected condition evaluates true or false.

### 4.2 Why `sqlmap` Fails to Auto-Detect This Injection
`sqlmap` was run with multiple configurations:
- `--technique=U` (UNION-based), tuned with `--union-cols`, `--prefix`, `--suffix`, `--level=5 --risk=3` — failed. UNION detection relies on reflected markers (NULL columns, random numbers) which this application never produces.
- `--technique=B` (boolean-based blind) with `--string="Administrator"`, `--level=5 --risk=3` — also failed. `sqlmap`'s generic boolean-blind payloads test standard WHERE-clause truth conditions (e.g. `AND '1'='1'`), which do not align with this application's custom oracle (an exact string-equality check against `'admin'`, not raw row truthiness).

**Conclusion:** this specific injection's oracle shape falls outside `sqlmap`'s default heuristics. Exploitation requires a **custom, manually written boolean-based blind extraction script**.

### 4.3 Dead Ends Investigated
- The Administrator-level page reached via the bypass exposes only a "Query Email" feature (`qUser` parameter), which is **not** SQL-injectable (hardcoded PHP lookup; `admin` is the only valid username, returning `admin@stheno.org`). No hidden controls, comments, or additional forms were found in the page source.
- `/phpmyadmin/` is reachable, but no valid MySQL credentials have been found. Attempts included: `root`/(blank — explicitly rejected by phpMyAdmin's `AllowNoPassword` setting), `root`/`toor`, `root`/`stheno`, `root`/`doomsday`, `root`/`password`, `root`/`medusa`, `root`/`gorgon`.

## 5. Evidence

**1. Initial attempt — network issue surfaces**
`extract.sh` missing and `sqlmap` failing with "No route to host", before the VM network issue was diagnosed.
![Initial sqlmap network issue](screenshots/01-initial-sqlmap-network-issue.png)

**2. Both target VMs confirmed running**
VirtualBox Manager showing both "Doomsday CTF Control Server" and "Doomsday CTF Doomsday Server" powered on simultaneously, as the challenge requires.
![Both VMs running](screenshots/02-vm-list-both-running.png)

**3. Connectivity failure diagnosed**
`ping -c 3 192.168.56.105` returning "Destination Host Unreachable" — the connectivity issue before the VM reset fix.
![Ping host unreachable](screenshots/03-ping-host-unreachable.png)

**4. Directory enumeration results**
Full `gobuster` scan showing `/login/`, `/resources/`, `/javascript/`, `/phpmyadmin/`, `flag.php`, plus manual recon of the `qUser` parameter.
![Gobuster results](screenshots/04-gobuster-results.png)

**5. Network interface diagnosis**
`ip a` output captured while troubleshooting the connectivity issue.
![Network diagnosis](screenshots/05-network-diagnosis-ip-a.png)

**6. sqlmap UNION-based attempt — failed**
`sqlmap --technique=U` concluding the `username` parameter "does not seem to be injectable".
![sqlmap UNION fail](screenshots/06-sqlmap-union-fail.png)

**7. sqlmap boolean-blind attempt — failed**
`sqlmap --technique=B`, tuned with `--level=5 --risk=3 --dbms=mysql`, also concluding not injectable.
![sqlmap boolean-blind fail](screenshots/07-sqlmap-boolean-blind-fail.png)

**8. phpMyAdmin discovered, credentials not yet found**
phpMyAdmin login page and "Access denied for user 'root'@'localhost'" after credential guesses.
![phpMyAdmin access denied](screenshots/08-phpmyadmin-access-denied.png)

**9. Extraction script — draft structure**
Pseudocode/structure for the custom blind boolean-based extraction script, drafted in Mousepad.
![Extraction script draft](screenshots/09-extraction-script-draft.png)

*(Add further screenshots here — e.g. the manual SQLi bypass showing "Account Type: Administrator", the countdown source, and the final flag — as you complete the remaining steps.)*

## 6. Tools Used

`nmap`, `gobuster`, `sqlmap`, `Burp Suite`, Firefox DevTools, manual SQL injection testing.

---
*This report documents reconnaissance and vulnerability analysis performed in a controlled, isolated lab environment (VirtualBox host-only network) for coursework purposes only.*
