# QR Code Security Checker (v2.0)

A **100% offline, privacy-first** Cyber Security course project that decodes QR codes inside the browser and warns users about **quishing (QR phishing)**, malicious schemes, brand impersonation, insecure Wi-Fi, and tampered EMVCo payment QR codes *before* they open them.

## Quick Start (How to Run)
1. **Open the app:** Double-click `qr_security_checker.html` in Chrome, Edge, or Firefox. (Zero internet or server required!)
2. **Test with real QR images:** Drag any PNG from `sample_qr_codes/` into the Upload box.
3. **Run live tests:** Click the **Test Suite** tab inside the app (22/22 PASS).
4. **View Architecture & Rules:** Click the **Architecture & Rules** tab inside the app.
5. **Camera tip:** Some browsers restrict webcam access on `file://` URLs. To demo live camera scanning, run:
   ```bash
   python3 -m http.server 8000
   ```
   and open `http://localhost:8000/qr_security_checker.html`.

## Project Structure
- `qr_security_checker.html` — Standalone single-file offline web app (jsQR 1.4.0 + analysis engine + UI bundled)
- `src/analyzer.js` — Modular, zero-network security analysis engine (Node.js & browser compatible)
- `src/app_template.html` — Clean HTML5/CSS3/JS UI source template
- `vendor/jsQR.min.js` & `vendor/jsQR.js` — Local copy of jsQR 1.4.0 (SHA-384 documented in report)
- `build.mjs` — Zero-dependency bundler (`node build.mjs` writes both `qr_security_checker.html` and `index.html`, so GitHub Pages never serves a stale build)
- `tests/run_tests.mjs` — Automated verification suite (`node tests/run_tests.mjs` → **38/38 PASS**)
- `sample_qr_codes/` — 13 real scannable QR code PNGs for live classroom demo
- `report/QR_Code_Security_Checker_Report.pdf` — Print-ready submission report PDF
- `report/project_report.html` — Editable HTML report (open in browser → fill `[Your Name]`, `[Roll No.]`, `[Sir's Name]` → click **Print / Save as PDF**)
- `report/PROJECT_REPORT.md` — Editable Markdown report for Word / Google Docs / GitHub

## Rebuilding & Running Tests
```bash
node build.mjs
node tests/run_tests.mjs
```

## Changelog
- **2027-01-01** — Secret masking now covers every place a secret can hide, not just the main content: URL fragments (`#access_token=…` from OAuth callbacks) are masked in the breakdown, tokens inside SMS/`mailto:` bodies are masked before display, history storage and export, and the "@" trick finding no longer echoes an embedded `user:password`. `node build.mjs` now also writes `index.html` so the GitHub Pages copy cannot drift behind the standalone file. Tests 34 → 38.
