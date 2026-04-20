# 🐺 XSS Finder
### Cross-Site Scripting Vulnerability Detection Tool
**Cyber Wolf Team** · Mini Project · For Educational & Authorized Testing Only

---

```
 ██╗  ██╗███████╗███████╗    ███████╗██╗███╗   ██╗██████╗ ███████╗██████╗
 ╚██╗██╔╝██╔════╝██╔════╝    ██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
  ╚███╔╝ ███████╗███████╗    █████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
  ██╔██╗ ╚════██║╚════██║    ██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
 ██╔╝ ██╗███████║███████║    ██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
 ╚═╝  ╚═╝╚══════╝╚══════╝    ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝
```

---

## 📌 Overview

**XSS Finder** is an automated Cross-Site Scripting (XSS) vulnerability detection tool built in Python 3. It scans web applications for reflected and form-based XSS vulnerabilities by injecting a comprehensive list of payloads into URL parameters and HTML form fields, then analyzing server responses for unescaped reflection.

> ⚠️ **This tool is strictly for educational purposes and authorized penetration testing. Never use it on any system you do not own or have explicit written permission to test.**

---

## 📁 Project Structure

```
XSS-Finder/
├── xss_finder.py       ← Main scanner script
└── payloads.txt        ← 9,041 XSS payloads covering 163 HTML elements & 117 event handlers
```

---

## ✨ Features

- 🔍 **Dual-phase scanning** — URL parameters (Phase 1) + HTML forms (Phase 2)
- 📂 **External payload file** — payloads loaded from `payloads.txt` at runtime
- 🎨 **Color-coded terminal output** — RED for vulnerabilities, GREEN for safe, YELLOW for warnings
- 📊 **Live progress counter** — shows each payload being tested in real time
- 🧾 **Detailed scan report** — lists every vulnerability found with param, payload, and full URL
- 🛡️ **Remediation tips** — printed after every scan
- ⏱️ **Rate limiting** — 100ms delay between requests to avoid server overload
- 🌐 **HTTPS support** — works with both HTTP and HTTPS targets including ngrok tunnels

---

## 🧬 Payload Coverage

`payloads.txt` contains **9,041 payloads** — one of the most comprehensive XSS payload sets available.

| Metric | Count |
|--------|-------|
| Total payloads | 9,041 |
| HTML elements targeted | 163 |
| Unique event handlers | 117 |
| JS trigger functions | alert, prompt, confirm |

### Attack Techniques Covered

| Category | Description |
|----------|-------------|
| **Script injection** | Direct `<script>` tags, mixed case, double-encoded |
| **Image / media errors** | `onerror`, `onload` on `<img>`, `<audio>`, `<video>`, `<source>` |
| **SVG animation events** | `onbegin`, `onend`, `onrepeat` via `<animate>`, `<set>` |
| **Drag & drop** | `ondrag`, `ondragstart`, `ondrop`, `ondragover` across all elements |
| **Focus & keyboard** | `onfocus`, `onblur`, `onkeydown` with autofocus tricks |
| **Mouse & pointer API** | Full pointer events: `onpointerdown` → `onpointerrawupdate` |
| **CSS transitions** | `ontransitionend`, `ontransitioncancel`, `ontransitionrun`, `ontransitionstart` |
| **CSS animations** | `onanimationstart`, `onanimationend`, `onanimationiteration`, `onanimationcancel` |
| **Form events** | `onsubmit`, `onreset`, `oninvalid`, `oninput`, `onchange`, `onsearch` |
| **Clipboard events** | `oncopy`, `oncut`, `onpaste`, `onbeforecopy`, `onbeforecut` |
| **JavaScript URI** | `javascript:alert()` in `href`, `src`, `data`, `action` attributes |
| **iframe/object/embed** | `onload`, `onerror`, `onreadystatechange` on embedded content |
| **Data URI injection** | `data:text/html` based XSS vectors |
| **Encoded & obfuscated** | URL-encoding, HTML entities, `eval(atob(...))`, `String.fromCharCode` |
| **Custom HTML elements** | Non-standard tags (`<xss>`, `<custom tags>`, `<a2>`, etc.) |
| **Context breakouts** | `">`, `'>`, `</script>` to escape attribute and tag contexts |

> Payloads are loaded dynamically — add, remove, or edit entries in `payloads.txt` without modifying the scanner. Lines starting with `#` are treated as comments and skipped.

---

## ⚙️ Requirements

- **OS:** Kali Linux (recommended) or any Linux distro
- **Python:** 3.x
- **Dependencies:**

```bash
pip install requests beautifulsoup4
```

| Library | Purpose |
|---------|---------|
| `requests` | Sends HTTP GET/POST requests to the target |
| `beautifulsoup4` | Parses HTML to detect and extract form elements |
| `urllib.parse` | Breaks and rebuilds URLs with injected payloads |
| `sys`, `time`, `datetime` | CLI args, rate limiting, timestamps (stdlib) |

---

## 🚀 Installation

```bash
# 1. Clone or download the project
git clone https://github.com/cyberwolf/xss-finder.git
cd xss-finder

# 2. Install dependencies
pip install requests beautifulsoup4

# 3. Confirm both files are present
ls
# xss_finder.py   payloads.txt
```

---

## 💻 Usage

### Basic Syntax
```bash
python3 xss_finder.py "<target_url>"
```

### Examples

**Scan a URL with a GET parameter:**
```bash
python3 xss_finder.py "http://testsite.com/search?q=hello"
```

**Scan via ngrok HTTPS tunnel:**
```bash
python3 xss_finder.py "https://33e7-2409-408d-211-4437-70e9-178f-7f0f-7950.ngrok-free.app/search?q=test"
```

**No URL argument — interactive prompt:**
```bash
python3 xss_finder.py
# [?] Enter target URL: http://...
```

---

## 🔄 How It Works

```
You type command
python3 xss_finder.py "http://target.com/search?q=test"
        ↓
Banner displayed + payloads.txt loaded (9,041 payloads)
        ↓
┌──────────────────────────────────────────┐
│  PHASE 1 — URL Parameter Scanning        │
│                                          │
│  Detects all GET parameters in the URL   │
│  Injects each of 9,041 payloads          │
│  Checks if payload appears in response   │
│  → VULNERABLE if payload is reflected    │
└──────────────────────────────────────────┘
        ↓
┌──────────────────────────────────────────┐
│  PHASE 2 — HTML Form Scanning            │
│                                          │
│  Fetches the page HTML                   │
│  Finds all <form> elements               │
│  Injects 9,041 payloads into each field  │
│  Supports both GET and POST forms        │
│  → VULNERABLE if payload is reflected    │
└──────────────────────────────────────────┘
        ↓
Final Report: stats + all findings + remediation tips
```

---

## 📤 Sample Output

```
[+] Loaded 9041 payloads from 'payloads.txt'

  Target    : http://target.com/search?q=test
  Mode      : GET Params + HTML Form Scanning
  Payloads  : 9041 loaded from payloads.txt

[ Phase 1 ] Scanning URL Parameters...

  [1/9041] Testing: <script>alert('XSS')</script>

╔══════════════════════════════════════════╗
║  🚨  XSS VULNERABILITY FOUND            ║
╚══════════════════════════════════════════╝
  Parameter : q
  Payload   : <script>alert('XSS')</script>
  URL       : http://target.com/search?q=<script>...

[ Phase 2 ] Scanning HTML Forms...

  [safe] Parameter 'email' — no XSS detected

══════════════════════════════════════════════════════
  SCAN REPORT
══════════════════════════════════════════════════════
  Target     : http://target.com/search?q=test
  Payloads   : 9041 tested  (from payloads.txt)
  Scan Time  : 187.4s
  Timestamp  : 2026-04-20 14:30:00

  🚨  XSS vulnerability/vulnerabilities found!

  ⚠  Remediation Tips:
  • Sanitize all user input (use HTML encoding)
  • Use Content Security Policy (CSP) headers
  • Validate and whitelist input on server side
  • Use frameworks with built-in XSS protection
  • Set HttpOnly and Secure flags on cookies
```

> **Note:** With 9,041 payloads, a full scan takes ~15 minutes per parameter at 100ms delay. For quicker demos, you can trim `payloads.txt` to a focused subset.

---

## 🌐 Global Access with ngrok

To expose your local test target over HTTPS for presentations or remote demos:

```bash
# Terminal 1 — run your local target server
python3 <your_target_server>.py

# Terminal 2 — create HTTPS tunnel
ngrok http 8080

# Terminal 3 — scan against the public HTTPS URL
python3 xss_finder.py "https://<your-ngrok-id>.ngrok-free.app/search?q=test"
```

> ngrok provides a valid TLS certificate automatically. View all live requests at `http://127.0.0.1:4040` during the demo.

---

## 🛡️ Remediation Guide

| Fix | Description |
|-----|-------------|
| **HTML Encoding** | Escape `<`, `>`, `"`, `'` before inserting user input into HTML |
| **Content Security Policy** | Add `Content-Security-Policy` header to block inline scripts |
| **Input Validation** | Whitelist expected formats; reject `<script>`, `onerror`, `javascript:` |
| **Secure Frameworks** | Use Django, React, or Angular — they auto-escape output by default |
| **Cookie Flags** | Set `HttpOnly` and `Secure` flags to protect session cookies |

---

## 🎯 Legal Testing Targets

| Platform | URL | Type |
|----------|-----|------|
| Google XSS Game | `https://xss-game.appspot.com` | Online — 6 levels |
| PortSwigger Labs | `https://portswigger.net/web-security/xss` | Online — 30+ labs |
| Acunetix VulnWeb | `http://testphp.vulnweb.com/search.php?test=query` | Online — live target |
| DVWA | `http://localhost/dvwa` (local install) | Local — adjustable difficulty |
| OWASP Juice Shop | `http://localhost:3000` (Docker) | Local — realistic app |
| bWAPP | `http://localhost:80` (Docker) | Local — 100+ vulnerabilities |

---

## ⚠️ Legal Disclaimer

This tool is provided **strictly for educational and authorized security testing purposes only**.

- ✅ Use only on systems you **own** or have **explicit written permission** to test
- ✅ Use on intentionally vulnerable lab environments
- ❌ **Never** run against production websites or public services without authorization
- ❌ Unauthorized use may violate computer misuse laws in your jurisdiction

**The Cyber Wolf Team assumes no liability for misuse of this tool.**

---

## 👥 Credits

| Role | Detail |
|------|--------|
| **Team** | Cyber Wolf Team |
| **Type** | Mini Project — Security & Penetration Testing |
| **Language** | Python 3 |
| **Platform** | Kali Linux |

---

*Built for learning. Use wisely.* 🐺# XSS_Finder
