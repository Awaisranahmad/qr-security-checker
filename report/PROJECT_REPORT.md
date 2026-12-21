# QR Code Security Checker — Project Report

**Cyber Security Course Project**
- **Submitted by:** [Your Name] — [Your Roll No.]
- **Submitted to:** [Sir's Name / Instructor]
- **Course & Section:** Cyber Security — [Section]
- **Institution:** [University / Department Name]
- **Date:** December 2026

---

## Executive Summary
QR codes power modern digital payments (EMVCo / Raast), restaurant menus, campus Wi-Fi, and web logins. Because humans cannot read a QR matrix visually, attackers exploit this blind spot through **quishing (QR phishing)**. This project delivers a **100% offline, standalone web tool** (`qr_security_checker.html`) that decodes QR codes inside the browser using bundled `jsQR 1.4.0`, classifies the content type, masks secrets/passwords, checks **26 heuristic security rules**, validates EMVCo CRC-16 payment checksums, and displays a 0–100 risk score with clear reasons before the user opens anything.

---

## 1. Introduction
Quick Response (QR) codes store structured payloads (URLs, Wi-Fi configs, vCards, SMS, phone numbers, EMVCo payments) inside a 2D pixel matrix. Attackers abuse this opacity by placing fake QR stickers over legitimate codes or emailing malicious QR codes to bypass URL scanners. This attack is called **quishing**. This project provides a safe pre-click inspection layer that never opens or sends scanned data to any server.

## 2. Problem Statement & Objectives
Most users open scanned links immediately without checking their destination. The objectives are:
1. Decode QR codes from uploaded images, drag-and-drop, clipboard screenshots (`Ctrl+V`), live camera, or pasted text.
2. Classify payload types (Web Link, Wi-Fi, EMVCo Payment QR, UPI/Crypto Payment, SMS, Phone, Email, vCard/Calendar, App Link, Dangerous URI, Plain Text).
3. Score risks transparently (0–100) using clear, explainable heuristic rules.
4. Preserve complete privacy: 100% local processing with browser-enforced Content Security Policy (`connect-src 'none'`).

## 3. Requirements
- **Browser:** Modern Chrome, Edge, Firefox, or Safari.
- **Stack:** HTML5, Vanilla CSS3, JavaScript (ES2020+), bundled `jsQR 1.4.0`.
- **Network:** **None required.** Runs fully air-gapped offline with zero backend or database.

## 4. System Design & Architecture
| Module | File | Responsibility |
|---|---|---|
| Input | `src/app_template.html` | Image upload, drag & drop, `Ctrl+V` paste, WebRTC camera, raw text input |
| Decoder | `vendor/jsQR.min.js` | Canvas decoding with inversion attempts and quiet-zone padding retry |
| Classifier & Masker | `src/analyzer.js` | Content detection, embedded-link extraction, credential masking |
| Analysis Engine | `src/analyzer.js` | 26 heuristic rules, leetspeak/homograph checks, EMVCo CRC-16 |
| Safe Result & Export | `src/app_template.html` | `textContent` UI rendering, masked history (20), safe CSV/TXT/JSON export |

**Data Flow:** `User → Input → QR Decoder (jsQR) → Type Classifier & Masker → Heuristic Rule Engine → Risk Score → Safe Result View`. Pasted text bypasses the QR Decoder directly.

## 5. Risk Scoring Matrix (Cap: 100)
**Tiers:** `0–19` Low risk · `20–49` Suspicious · `50–100` High risk

| Rule | Points |
|---|---|
| Script, data, or file link (`javascript:`, `data:`, `file:`, `vbscript:`) | 80 |
| `@` authority spoofing trick | 50 |
| Program / installer download (`.apk`, `.exe`, `.msi`, `.bat`, `.sh`, `.ps1`, etc.) | 50 |
| Possible brand imitation (30 global & Pakistani brands, official allowlist) | 50 |
| Payment request URI (`upi:`, `bitcoin:`, `ethereum:`, etc.) | 40 |
| Open Wi-Fi (`T:nopass`) | 40 |
| Malformed address / invalid EMVCo CRC-16 checksum | 40 |
| IP address used as host (IPv4, IPv6, decimal, hex) | 35 |
| Punycode domain (`xn--`) | 30 |
| WEP Wi-Fi | 30 |
| SMS / MMS URI (`sms:`, `smsto:`) | 30 |
| EMVCo payment QR (`000201` — Raast / UPI / card QR) | 30 |
| App deep link (`intent:`, `market:`, `whatsapp:`, `tg:`, etc.) | 30 |
| Shortened link (`bit.ly`, `tinyurl.com`, `t.co`, etc.) | 25 |
| Look-alike non-ASCII Unicode characters | 25 |
| No HTTPS encryption (explicit `http://` or `ftp://`) | 20 |
| Phone call action (`tel:`, `callto:`) | 20 |
| Phishing keywords (`login`, `verify`, `secure`, `otp`, etc.) | 10 each (max 20) |
| Risky TLD, 3+ subdomains, non-standard port, open redirect param | 15 each |
| 3+ hyphens (excl. `xn--`), long URL (>100 chars), email, secured Wi-Fi | 10 each |

## 6. Security Design of the Tool (Hardening)
- **Zero-Network CSP:** `default-src 'none'; connect-src 'none';` prevents any data exfiltration at the browser level.
- **XSS-Safe Display:** Zero `innerHTML`, `outerHTML`, `eval`, or `document.write`; all dynamic text uses `textContent`.
- **Automatic Credential Masking:** Wi-Fi passwords (`P:...`), URL credentials (`user:pass@`), and sensitive query params (`token`, `otp`, `pwd`) are masked before display, history, and export.
- **CSV Formula Injection Guard (CWE-1236):** Neutralizes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r`.
- **Supply-Chain Hardening:** `jsQR 1.4.0` is bundled locally inside `qr_security_checker.html` (no public CDN dependency).
  - `SHA-384 (vendor/jsQR.min.js)`: `hStSInNIZ8ljtOVrmrgf7zdHMapaLBWoSnPTtF0nzsybp4+LuhDz6sHuEVpWIX8o`
- **Camera Privacy Lifecycle:** Camera `MediaStream` tracks automatically stop after a successful scan or tab switch.
- **No Clickable Threats:** Scanned links are never rendered as `<a href>` tags; defanged IOCs (`hxxps://…[.]xyz`) are provided instead.

## 7. Testing Results (34/34 Automated Assertions + 13/13 Real QR PNGs)
All 10 Core tests, 5 Upgrade tests, 7 Bonus edge-case tests, 8 security-hardening tests, and 4 static HTML audit checks passed (**34/34**). Additionally, all **13 generated sample QR code PNGs** decoded cleanly through `jsQR 1.4.0`.

| Group | Input | Score | Result |
|---|---|---|---|
| Core | `https://www.google.com` | 0 | Low risk |
| Core | `http://192.168.1.5/login` | 65 | High risk |
| Core | `https://paypa1-secure.xyz/verify` | 85 | High risk |
| Core | `https://google.com@evil.com` | 50 | High risk |
| Core | `https://bit.ly/abc` | 25 | Suspicious |
| Core | `javascript:alert(1)` | 80 | High risk |
| Core | `WIFI:T:nopass;S:Cafe;;` | 40 | Suspicious |
| Core | `https://example.com/app.apk` | 50 | High risk |
| Core | `tel:+923001234567` | 20 | Suspicious |
| Core | `Hello class` | 0 | Low risk |
| Upgrade | `192.168.1.5/login` | 45 | Suspicious |
| Upgrade | `google.com@evil.com` | 50 | High risk |
| Upgrade | `paypalsecure.com` | 60 | High risk |
| Upgrade | `pineapple.com` | 0 | Low risk |
| Upgrade | vCard containing `http://bit.ly/abc` | 45 | Suspicious |
| Bonus | `WIFI:T:WEP;S:LabWifi;P:SuperSecret123;;` | 30 | Suspicious (Masked) |
| Bonus | `https://xn--pple-43d.com` | 30 | Suspicious |
| Bonus | `SMSTO:+923001234567:Send OTP` | 30 | Suspicious |
| Bonus | EMVCo QR (invalid CRC-16) | 70 | High risk |
| Bonus | EMVCo Raast QR (valid CRC-16: `5980`) | 30 | Suspicious |
| Bonus | `student@university.edu.pk` | 10 | Low risk |
| Bonus | `intent://scan/#Intent;scheme=zxing;end` | 30 | Suspicious |
| Bonus | `<script>alert("xss")</script>` | 0 | Low risk (Safe text) |

### Bugs Caught & Fixed During Testing
1. **`google.com@evil.com` Email Collision:** Fixed by checking domain/IP patterns on the local-part before classifying as an email address.
2. **Punycode Hyphen False Positive:** Fixed by stripping the mandatory `xn--` prefix before counting domain hyphens.

## 8. Limitations, Future Work & Conclusion
- **Limitations:** Heuristic checks can have false positives/negatives; no live blacklist/WHOIS lookup (offline by design); short links are not expanded; curated 30-brand list.
- **Future Work:** Optional secure backend proxy for Google Safe Browsing / PhishTank, sandboxed short-link expansion, mobile PWA wrapper, and WebAssembly ML classifier.
- **Conclusion:** Simple, transparent client-side heuristics combined with strict security engineering (CSP, `textContent`, masking, CRC-16, CSV neutralization) effectively protect users against quishing before they click.

## 9. References
1. Cozmo, *jsQR 1.4.0*, https://github.com/cozmo/jsQR
2. OWASP Foundation, *QRLJacking*, https://owasp.org
3. IETF RFC 3986, *Uniform Resource Identifier (URI): Generic Syntax*
4. EMVCo, *QR Code Specification — Merchant-Presented Mode (CRC-16/CCITT-FALSE)*
5. MITRE CWE-1236, *Improper Neutralization of Formula Elements in a CSV File*
