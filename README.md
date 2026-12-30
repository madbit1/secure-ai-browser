Secure AI Browser
=================

[Download the latest Windows release](https://github.com/madbit1/secure-ai-browser/releases/latest) · [Setup and troubleshooting](https://madbit1.github.io/secure-ai-browser.html)

If an older version stalls during an update, expand **Assets** and run the installer ending in **.exe**. Version 0.2.7 fixes stalled downloads and adds a progress indicator.

An Electron-based secure browser with:
- Adaptive AI protection (backend FastAPI)
- Tor proxy toggle
- Anti-tracking and basic fingerprinting minimization
- Encrypted password vault with recovery (secret key + email flow placeholder)
- Tabs (new, duplicate, close, activate)
- Settings window controlling Tor and Vault

Quick start (Windows)
---------------------
1. Install Python 3.10+ and Node.js 18+
2. Open PowerShell in project root
3. Run: `npm run backend:setup:win`
4. Start app: `npm start`

Notes
-----
- Backend starts on `http://127.0.0.1:5005`
- Tor proxy toggle assumes Tor SOCKS at `127.0.0.1:9050` (use Tor Browser or tor service)
- Vault stored in app userData directory, encrypted with AES-256-GCM derived from master password


