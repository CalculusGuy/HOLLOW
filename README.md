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

## 🎯 Overview

**HOLLOW** is a lightweight, Python-based Red Team reconnaissance tool designed to identify Web Application Firewalls (WAFs), analyze their responses to controlled attack simulations, and investigate potentially exposed origin servers.

Instead of blindly testing exploits, HOLLOW maps the defense first.

It performs baseline probing, analyzes HTTP response behavior, fingerprints WAF technologies, evaluates payload mutations, and generates actionable evasion intelligence.

> **Understand the defense before testing the attack surface.**

---

## 🚀 Features

- **Behavioral WAF Fingerprinting:** Identifies major WAF technologies, including Cloudflare, AWS WAF, Akamai, Sucuri, F5 BIG-IP, and Imperva using HTTP headers and response signatures.

- **Block Detection:** Sends controlled XSS and SQLi test payloads to analyze HTTP responses, including `403`, `406`, and other potential filtering indicators.

- **Concurrent Payload Mutation (`--mutate`):** Generates and tests 8 payload variations:
  - URL Encoding
  - Double URL Encoding
  - Hex Encoding
  - Case Switching
  - Inline Comments
  - Null Byte Injection
  - Tab Substitution
  - HTML Entity Encoding

  Uses `ThreadPoolExecutor` with up to 10 workers and fail-fast cancellation when a potential bypass is identified.

- **Rate-Limit Resilience:** Detects `429` and `503` responses, applies exponential backoff, rotates User-Agents, and retries requests up to 3 times.

- **Origin IP Hunter:** When Cloudflare is detected, queries the HackerTarget API for subdomain intelligence, resolves discovered subdomains, filters known Cloudflare IP ranges, and validates potential origin candidates through Host-header checks.

- **Evasion Testing (`--evade`):** Evaluates alternative HTTP request headers, including `X-Forwarded-For`, to investigate header-based trust configurations.

- **Colorized CLI:** Provides structured terminal output, clear testing indicators, and a custom startup banner for streamlined reconnaissance.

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
    │
    └── bypass.py           # Evasion testing, payload mutations,
                            # strategy recommendations
```

### Workflow

```text
              Target URL
                  |
                  v
           Baseline Probing
                  |
                  v
          WAF Fingerprinting
                  |
                  v
           Block Detection
                  |
          +-------+-------+
          |               |
          v               v
       --mutate         --evade
          |               |
          v               v
     Payload Tests    Header Tests
          |               |
          +-------+-------+
                  |
                  v
          Origin IP Discovery
                  |
                  v
          Candidate Validation
                  |
                  v
         Evasion Intelligence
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

Identify the WAF protecting a target and analyze its baseline response behavior.

```bash
python main.py -t https://example.com
```

### 2. Fingerprinting + Concurrent Payload Mutations

Enable concurrent testing of generated payload variations.

```bash
python main.py -t https://example.com --mutate
```

### 3. Evasion Testing

Evaluate alternative HTTP request headers and potential trust-based filtering behavior.

```bash
python main.py -t https://example.com --evade
```

### 4. Combined Testing

Run fingerprinting, payload mutation, and header-based evasion testing together.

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
[*] Testing 8 mutations concurrently (max 10 workers)...

    [BLOCKED] URL Encoded failed. Status: 403
    [BLOCKED] Inline Comments failed. Status: 403
    [BLOCKED] Hex Encoded failed. Status: 403
    [BLOCKED] Double URL Encoded failed. Status: 403
    [BLOCKED] Case Switched failed. Status: 403
    [BLOCKED] Null Byte Injected failed. Status: 403
    [BLOCKED] Tab Substituted failed. Status: 403
    [BYPASS] HTML Entity Encoded worked! Status: 200 OK

[+] Winning mutation: HTML Entity Encoded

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

*Illustrative output. Actual results depend on the target, network conditions, and WAF configuration.*

---

## 🧠 Supported WAFs & Intelligence

| WAF | Detection Indicators | Testing Intelligence |
|:---|:---|:---|
| Cloudflare | `cf-ray`, Cloudflare headers, block pages | Origin discovery, encoding analysis |
| AWS WAF | AWS-related headers and response signatures | Request normalization, chunked encoding |
| F5 BIG-IP | BIG-IP and F5 signatures | Encoding and HTTP method handling |
| Imperva | `incapsula`, `x-iinfo`, access-denied pages | SQLi filtering, inline comment normalization |
| Akamai | Akamai and `akamaighost` headers | Obfuscation and case normalization |
| Sucuri | `x-sucuri-id`, Sucuri headers | Header handling and filtering analysis |

**Note:** WAF identification is heuristic-based. HTTP headers, response signatures, and blocking behavior are indicators rather than definitive proof of a particular WAF.

---

## 🛡️ Responsible Use

HOLLOW is developed for authorized security testing, Red Team research, and educational purposes.

Use this tool exclusively against:

- Systems you own.
- Systems for which you have explicit written authorization.
- Bug bounty targets, strictly within their published scope and program rules.

Do not use HOLLOW to test unauthorized third-party systems or violate applicable laws.

The author assumes no responsibility for misuse or damage resulting from unauthorized use.

---

## 👨‍💻 Author

**Nilanjan Chowdhury**

Offensive Security Researcher · AI/LLM Red Teaming

- **GitHub:** [@CalculusGuy](https://github.com/CalculusGuy)
- **LinkedIn:** [Nilanjan Chowdhury](https://www.linkedin.com/in/nilanjan-chowdhury-a36787359/)
- **Medium:** [@nilanjan.calculus](https://medium.com/@nilanjan.calculus)
- **Portfolio:** [CalculusGuy](https://calculusguy.github.io/nilanjanchowdhury.github.io/)

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">

# ⚔️ HOLLOW v3

**Map the defense. Bypass the wall.**

If HOLLOW is useful to you, consider giving the repository a ⭐.

**Built for reconnaissance. Designed for adversarial thinking.**

</div>
