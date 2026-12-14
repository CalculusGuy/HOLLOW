 <div align="center">

# ⚔️ HOLLOW v3

### WAF Fingerprinting & Bypass Profiler

**Red Team Reconnaissance · Behavioral Fingerprinting · Evasion Intelligence**

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Red Teaming](https://img.shields.io/badge/Red_Teaming-DC2626?style=for-the-badge)](https://github.com/CalculusGuy/Hollow)
[![License](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

**Created by [Nilanjan Chowdhury](https://github.com/CalculusGuy)**

</div>

---

## 🎯 What is HOLLOW?

**HOLLOW** is a lightweight, Python-based Red Team reconnaissance tool designed to identify Web Application Firewalls (WAFs), evaluate their responses to controlled attack simulations, and investigate potentially exposed origin servers.

Instead of blindly firing exploits, HOLLOW maps the defense first.

It sends baseline requests followed by controlled test payloads to analyze blocking behavior, fingerprint WAFs through HTTP headers and response bodies, and generate tailored evasion intelligence.

**The objective is simple: Understand the defense before testing the attack surface.**

---

## 🚀 Features

- **Behavioral WAF Fingerprinting:** Identifies major WAFs, including Cloudflare, AWS WAF, Akamai, Sucuri, F5 BIG-IP, and Imperva, using HTTP headers and response signatures.
- **Block Detection:** Sends controlled XSS and SQLi test payloads to analyze HTTP responses (403/406) and identify filtering behavior.
- **Concurrent Payload Mutator (`--mutate`):** Generates payload variations using URL encoding, hex encoding, case switching, and inline comments. Tests mutations concurrently using `ThreadPoolExecutor` with up to 10 workers.
- **Origin IP Hunter:** When Cloudflare is detected, queries the HackerTarget API for subdomain intelligence, resolves discovered subdomains, filters known Cloudflare IP ranges, and validates potential origin candidates through Host-header checks.
- **Evasion Testing (`--evade`):** Tests alternative HTTP request headers, such as `X-Forwarded-For`, to evaluate header-based trust configurations.
- **Colorized CLI:** Provides clean, readable terminal output for real-time reconnaissance.

---

## 🏗️ Architecture

```text
HOLLOW/
│
├── main.py                 # CLI entry point
├── requirements.txt        # Project dependencies
│
└── core/
    ├── __init__.py
    ├── fingerprint.py      # WAF detection, behavioral analysis,
    │                       # origin IP validation
    └── bypass.py           # Evasion testing, mutations,
                            # strategy recommendations
```

---

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/CalculusGuy/Hollow.git
cd Hollow
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

**Requirements:** Python 3.10+

---

## 💻 Usage

### 1. Basic WAF Fingerprinting

```bash
python main.py -t https://example.com
```

### 2. Fingerprinting + Concurrent Payload Mutations

```bash
python main.py -t https://example.com --mutate
```

### 3. Evasion Testing

```bash
python main.py -t https://example.com --evade
```

### 4. Combined Testing

```bash
python main.py -t https://example.com --mutate --evade
```

---

## 📊 Example Output

```text
[*] Scanning target: https://www.digitalocean.com

[*] Probing for WAF signatures...

[+] WAF Detected: CLOUDFLARE
[!] Attack payload was BLOCKED (Status: 403)

[*] --mutate flag detected. Generating payload mutations...
[*] Testing 4 mutations concurrently (max 10 workers)...

    [BLOCKED] Hex Encoded failed. Status: 403
    [BLOCKED] Inline Comments failed. Status: 403
    [BLOCKED] URL Encoded failed. Status: 403
    [BLOCKED] Case Switched failed. Status: 403

    [-] No mutation bypassed the WAF.

[*] Cloudflare detected. Attempting to find Origin IPs...

[*] Searching for subdomains via HackerTarget...

[+] Found 50 unique subdomains.

[+] Potential bypass subdomains found. Resolving to IPs...

    -> agent.digitalocean.com resolves to 199.232.100.233
    -> cloud.digitalocean.com resolves to 104.19.173.68
    -> coffee-nyc3.digitalocean.com resolves to 162.243.188.133

[*] Validating resolved IPs against the origin...

    [-] cloud.digitalocean.com — Cloudflare IP range, skipping.
    [-] coffee-nyc3.digitalocean.com — unreachable: Read timed out.
    [-] agent.digitalocean.com — status 500, not a confirmed origin.

    [-] No confirmed exposed origin IPs found.

[*] Suggested Bypass Strategies:

    -> Cloudflare detected: Investigate historical DNS records.
    -> Evaluate internal attack surfaces for potential SSRF exposure.
```

---

## 🧠 Supported WAFs & Intelligence

| WAF | Detection Indicators | Testing Intelligence |
|---|---|---|
| Cloudflare | `cf-ray`, Cloudflare headers, block pages | Origin infrastructure discovery, encoding analysis |
| AWS WAF | AWS-related headers and response signatures | Request normalization, chunked encoding |
| F5 BIG-IP | BIG-IP and F5 signatures | Encoding and HTTP method handling |
| Imperva | `incapsula`, `x-iinfo`, access-denied pages | SQLi filtering, inline comment normalization |
| Akamai | Akamai and `akamaighost` headers | Obfuscation and case normalization |
| Sucuri | `x-sucuri-id`, Sucuri headers | Header handling and filtering analysis |

> **Note:** WAF identification is heuristic-based. Header signatures, block pages, and response behavior are indicators, not definitive proof of a particular WAF.

---

## 🛡️ Responsible Use

HOLLOW is developed exclusively for authorized security testing and educational research.

Use this tool only against:

- Systems you own.
- Systems for which you have explicit written authorization.
- Bug bounty targets, strictly within their published scope and rules.

Do not use HOLLOW to attack unauthorized third-party systems or violate applicable laws.

The author assumes no responsibility for misuse.

---

## 👨‍💻 Author

**Nilanjan Chowdhury**

Offensive Security Researcher · AI/LLM Red Teaming

- **GitHub:** [@CalculusGuy](https://github.com/CalculusGuy)
- **LinkedIn:** [Nilanjan Chowdhury](https://www.linkedin.com/in/nilanjan-chowdhury-a36787359/)
- **Medium:** [@nilanjan.calculus](https://medium.com/@nilanjan.calculus)

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">

### ⚔️ HOLLOW v3

**Map the defense. Bypass the wall.**

⭐ If HOLLOW is useful to you, consider giving the repository a star!

</div>
