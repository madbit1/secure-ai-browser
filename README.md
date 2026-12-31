Secure AI Browser
=================

[Download the latest Windows release](https://github.com/madbit1/secure-ai-browser/releases/latest) · [Setup and troubleshooting](https://madbit1.github.io/secure-ai-browser.html)

If an older version stalls during an update, expand **Assets** and run the installer ending in **.exe**. Version 0.2.7 fixes stalled downloads and adds a progress indicator.

An Electron-based secure browser with:

**Security & privacy**
- Full anonymizer stack: Tor proxy toggle with exit-IP verification, rotation, bridges, and a kill switch that halts traffic when the Tor path can't be verified
- **Sentry Tor monitoring**: live circuit view (guard/middle/exit with Tor Project flags + BadExit detection) and a continuous exit-tampering probe — if the exit modifies content, the browser rotates to a fresh circuit automatically
- Differential AI self-test — proves the local model is genuinely running, not a canned verdict
- On-device AI threat detection — heuristic + local model (Ollama, 127.0.0.1 only); no browsing data ever leaves the machine
- **300,000+ domain blocking** (EasyList + EasyPrivacy + HaGeZi + weekly StevenBlack upstream sync) at ~0.5 µs per lookup — every network request checked
- Anti-fingerprinting: WebGL/Canvas/UA spoofing controls, HTTPS-Only upgrades
- Per-site container isolation and pinned tabs
- See `WHITEPAPER.md` for the architecture and honest threat model

**Vault**
- AES-256-GCM password vault with LUKS-style multi-slot key model — rotate any credential without orphaning entries
- Optional **cryptographic two-factor unlock**: master password XOR-split against a second secret — no single factor can open the vault
- Recovery key + revocable emailed recovery code + persisted recovery email
- Optional webhook alert on every unlock/reset attempt (Discord, Telegram, n8n — your endpoint)
- Separate encrypted card wallet (masked PANs, re-auth per reveal)
- Import logins from other managers — CSV exports from KeePassXC, Chrome/Edge, Firefox, Bitwarden and LastPass; pick or drag-and-drop the file, preview before commit, duplicates skipped
- Login handler is switchable: built-in vault, a third-party extension, or off — autofill badges stay out of the way of external managers

**Usability**
- Gesture-aware popup blocking with an OAuth opener bridge — "Sign in with Google" works, ad popups don't
- AI auto-tagged favorites: searchable by keyword (title + URL + tags), keyboard-navigable dropdown
- Hardware acceleration toggle (GPU rasterization / software fallback) + one-press restart
- Passkeys/WebAuthn via Windows Hello — gesture-gated so pages can't spam prompts at load
- Link switcher for OS-launched URLs — when set as the default browser, incoming links can be forwarded to another installed browser instead
- Embedded DevTools dock (F12 — right-side panel, draggable splitter); adaptive toolbar; dark/light/system theming + optional forced dark mode on websites

Quick start (Windows)
---------------------
1. Install Python 3.10+ and Node.js 18+
2. Open PowerShell in project root
3. Run: `npm run backend:setup:win`
4. Start app: `npm start`

Roadmap
-------
- Mobile version (Android/iOS) is planned — the security model (local AI, sentry Tor monitoring, vault crypto) is designed to port.

Notes
-----
- Backend starts on `http://127.0.0.1:5005`
- Tor proxy toggle assumes Tor SOCKS at `127.0.0.1:9050` (use Tor Browser or tor service)
- Vault stored in app userData directory: AES-256-GCM entries under a random data key, wrapped per credential (master password, recovery key, email code); optional XOR-split two-factor unlock


