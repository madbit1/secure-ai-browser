# FAQ

**Does it send anything anywhere?**
No telemetry, no analytics, no accounts. The only outbound calls beyond pages you visit are Tor verification endpoints (`check.torproject.org`, `api.ipify.org`, `ip-api.com`) — only when Tor/Check is used — and your local services. Full list in the whitepaper.

**Why did a warning page appear?**
The pre-navigation gate flagged the host — blocklist hit or AI/heuristic verdict. Choose Leave, Proceed once, or Trust permanently.

**Are two-way bookmark syncs possible with Chrome?**
No — Chrome write-locks its own bookmarks file. **Sync Now** is one-way (their new bookmarks → in), with tombstones so your deletions stick.

**Can I use Chrome Web Store extensions?**
The store itself is Chrome-only. But any unpacked MV3 extension folder loads — Settings → Extensions.

**Why does Windows ask for a PIN on some sites?**
That's Windows Hello / passkeys — spec-correct WebAuthn behavior, same as Chrome. Not the vault.

**Is the AI always on?**
No — optional and local-only via Ollama. The browser is fully functional without it.
