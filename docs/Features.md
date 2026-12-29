# Features

## Protection layers (in order)

1. **Blocklist before navigation** — 230k+ domains from EasyList, EasyPrivacy and a threat-intel feed checked *before* a page loads. Trackers, ads and known-malicious hosts never receive a request.
2. **HTTPS-Only** — every navigation upgrades to HTTPS before loading. `localhost` and `.onion` exempt.
3. **AI threat scan** — optional local Ollama model reviews pages for phishing/malware patterns. Fully on-device; the browser works without it.
4. **Fingerprint shielding** — canvas, WebGL, fonts, timezone and hardware vectors normalized per-session.
5. **Smart cookie handling** — auto-rejects tracking consent popups where a reject path exists.

## Tor

- Optional routing of **all** traffic through bundled `tor.exe` + pluggable transports (Snowflake, obfs4) for censored networks.
- **Kill switch**: if the Tor path can't be re-verified, traffic stops rather than leaking the real IP — fail closed, not fail open.
- Exit-IP display + timed auto-rotate (new identity on an interval).

## Containers

Per-tab isolated sessions — Personal, Work, Banking, Shopping, Temporary — Firefox-style. Cookies, storage and cache do not cross container boundaries. Right-click **+ Tab** to pick one.

## Vault

AES-256-GCM encrypted local vault for credentials and cards. Auto-locks on inactivity. Autofill is click-to-fill only — credentials never enter a page without an explicit click.

## Extensions

Loads unpacked Manifest V3 extensions via `session.loadExtension` — open-source extension checkouts (e.g. uBlock Origin source) work directly. Limitations: no popup UI surface, side panels, or `chrome.identity`.
