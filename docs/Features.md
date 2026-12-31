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

**Import:** CSV exports from KeePassXC, Chrome/Edge, Firefox, Bitwarden and LastPass (plus this app's own JSON) — pick the file or drag it onto the vault panel. A preview shows the detected source and new-vs-duplicate counts before anything is written.

**Manage:** searchable entry list — reveal, copy password/username, edit, delete per entry.

**Login handler:** switchable between the built-in vault, a third-party extension (e.g. Bitwarden installed via the extensions panel), or off — capture and fill both honor the choice.

**Passkeys:** WebAuthn works via Windows Hello — passkeys live in Windows, not the vault. Prompts require a real user gesture (spec-correct, same as Chrome) so pages can't fire them at load.

## DevTools

F12 / Ctrl+Shift+I / Ctrl+Shift+J opens DevTools as a panel docked at the right edge of the window — drag the splitter to resize. Requires Dev Mode (Settings → General).

## Link switcher (default-browser handoff)

When the browser is the Windows default, a link clicked in another app shows a switcher bar instead of loading blindly — open it here, forward it to another installed browser (detected via registry App Paths: Edge, Chrome, Firefox, Brave, Opera, Vivaldi), or "Always here" to stop asking. Forwarded links launch the chosen browser's exe directly; the exe path is validated against the detected list, never taken from the renderer.

## Appearance

Dark / light / system themes, plus an optional forced dark mode for websites (Chromium auto-dark; Settings → Appearance, takes effect after one restart).

## Extensions

Loads unpacked Manifest V3 extensions via `session.loadExtension` — open-source extension checkouts (e.g. uBlock Origin source) work directly. Limitations: no popup UI surface, side panels, or `chrome.identity`.
