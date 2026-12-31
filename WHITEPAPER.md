# Secure AI Browser — Technical Whitepaper

*Version 1.0 — architecture, threat model, guarantees, and honest limitations*

---

## 1. What this is

An Electron-based web browser built around three principles:

1. **Privacy by default** — Tor routing, fingerprinting resistance, tracker/malware blocking at network level, no telemetry of our own.
2. **Local intelligence** — threat detection via fast heuristics plus an optional local AI model (Ollama). No cloud inference; page content never leaves the device.
3. **User-owned security** — encrypted local vaults for credentials and cards, isolated browsing containers, and verifiable protections the user can test at any time.

It is a security tool first and a general browser second. This document describes what it actually does — including where it stops.

## 2. Architecture

```
┌─────────────────────────────────────────────────┐
│  Main process (working-main.js)                  │
│  ├── Navigation gate (will-navigate)             │
│  ├── webRequest filters (per-session)            │
│  ├── Tor control via backend API                 │
│  ├── Vault / wallet IPC (AES-256-GCM)            │
│  ├── .secx extension engine                      │
│  └── Ollama client (127.0.0.1 only)              │
├─────────────────────────────────────────────────┤
│  Renderer: chrome (working.html) + BrowserViews  │
│  ├── working-preload (internal pages, sandboxed) │
│  └── privacy-preload (external sites, sandboxed) │
├─────────────────────────────────────────────────┤
│  Backend (FastAPI, 127.0.0.1:5005)               │
│  └── tor_control → bundled tor.exe + lyrebird PT │
└─────────────────────────────────────────────────┘
```

- **Sandboxing**: every renderer runs `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`. External sites get a preload exposing *no* application API — only the fingerprint shield and the login/capture agent in an isolated world.
- **Session model**: one hardened default session plus isolated `persist:container-*` partitions (Personal/Work/Banking/Shopping) and an in-memory Temporary partition. Every session gets identical hardening — a container cannot bypass the blocklist, kill switch, or HTTPS-Only rules — and proxy changes apply to *all* sessions, so nothing can leak past Tor.
- **Local-only data**: vault, settings, trust list, votes and sessions live under the app's userData directory. Nothing is sent to Cognition or any third party by this application.

## 3. The navigation security gate

Every `http(s)` navigation is intercepted **before page bytes load**:

1. `will-navigate` → blocklist suffix lookup (Set-based, O(labels)) → instant block for known-bad hosts → friendly interstitial (Leave / Proceed once / Trust & proceed).
2. Heuristic analysis (domain reputation, suspicious TLDs, content/script patterns) → warning levels.
3. Post-load, the **local AI** (Ollama, `llama3.2` family default) classifies a bounded page sample. It can *escalate* a clean verdict to a warning banner — by design it can never weaken a block.

The gate runs in microseconds for the blocklist and milliseconds for heuristics; the model runs asynchronously (~1-2 s) so it never delays navigation.

## 4. Anonymity stack

- **Tor**: all web traffic is proxied through the bundled `tor.exe` (SOCKS5 `127.0.0.1:9050`); identity rotation via NEWNYM on the control port; exit IP verified against `check.torproject.org`.
- **Kill switch**: if verification fails, traffic is blocked while the proxy is *pinned* to the Tor SOCKS port — allowed traffic can only ride Tor or fail closed; there is no direct-connection path. A lockdown mode (reserved for confirmed hostile detections) blocks even the verification/local allowlist. Recovery auto-retries and can resurrect a dead Tor process.
- **Bridges**: obfs4 / WebTunnel / Snowflake via the bundled `lyrebird` pluggable transport for networks where Tor is blocked. Snowflake ships built-in bridge lines; obfs4 accepts user-supplied bridge lines.
- **Leak prevention**: WebRTC non-proxied UDP disabled, DNS resolved through the proxy path, locale/timezone normalized (`en-US`, UTC) so the exit's country doesn't correlate to your locale.
- **Verification, not vibes**: 🧅 Check fetches IP info over both direct and proxied sessions and shows the user real-vs-exit — a testable proof rather than a badge.
- **Sentry monitoring**: the control port's `circuit-status` is read live so the user can see the actual guard/middle/exit relays (Onionoo detail: country, flags, Tor Project's `bad_exit` marker). On top of that, a continuous exit-tampering probe fetches fixed-marker plaintext pages through Tor *and* direct — an exit injecting or stripping content cannot hide. On confirmed tampering (≥2 modified probes, or 1 + BadExit) the browser issues NEWNYM immediately and re-probes the fresh exit — verified live.
- **Honest limit**: passive logging by a relay cannot be detected client-side; the 3-hop split-knowledge design is the defense there. The probe catches what is catchable — active interference.

## 5. Fingerprinting resistance

Applied at document-start in the page's isolated world (invisible to page scripts):

- Canvas/WebGL/audio-context output perturbation (seeded per session — consistent, not noisy-random which is itself a signal)
- `navigator.*` normalization: `language`/`languages`, `userAgentData` brands, `hardwareConcurrency`, `deviceMemory`, plugins
- Timezone spoofed to UTC; `Intl` locale resolution returns `en-US`
- Screen/window metric normalization
- Client Hints sent *consistently* as Chrome (an empty hint set under a Chrome UA is itself a bot signature)
- WebAuthn: `credentials.get()` requires a user gesture (spec-correct; kills drive-by passkey prompts)

## 6. Blocking

- **300,000+ domains** — the bundled list (EasyList, EasyPrivacy, HaGeZi threat-intelligence) merged with a cached upstream snapshot (StevenBlack unified hosts, ~85k domains). The upstream sync refreshes weekly at startup, is served to other tools via the local backend (`/blocklist`, `/blocklist/hosts`, `/plugins`), and refuses to cache suspiciously small responses — a truncated fetch can't gut protection.
- Suffix-walk Set lookup: every hostname is checked in O(domain labels) — measured **~0.5 µs per lookup** on the full set; a 500-request page costs ~0.25 ms of total blocklist time.
- HTTPS-Only: navigations and subresources auto-upgrade `http→https`; `.onion` and localhost are exempt (Tor hidden services are already end-to-end encrypted; upgrading would break them).
- **Anti-bot compatibility shim**: verification providers (Cloudflare, hCaptcha, PerimeterX, DataDome, Arkose…) are exempt from third-party cookie stripping — without it, challenge iframes can't complete and sites loop forever. Same approach as Firefox ETP's shim list; still heuristic-scanned, not trusted.
- **Gesture-aware popup blocking**: `window.open` is denied unless fired within 2.5 s of a real input gesture (tracked per-webContents, iframe clicks included). OAuth "Sign in with X" flows open as real popup windows; timer/ad popups die with a toast.
- **OAuth opener bridge**: Electron+BrowserView popups get `window.opener = null` natively (no webPreferences combination restores it). The popup gets an injected opener shim whose `postMessage` relays through the main process and is re-dispatched in the opener as a real `MessageEvent` — Facebook→Google sign-in verified end-to-end.

## 7. Vaults

- **Password vault**: AES-256-GCM with a **LUKS-style multi-slot key model** — entries encrypt under a random 256-bit data key; each credential (master password, recovery key, email code) gets a PBKDF2 verifier plus a wrap slot holding the data key. Key derivation is **PBKDF2-HMAC-SHA512 at 300,000 iterations** (OWASP-current), stamped per credential — legacy 120k vaults still open and upgrade transparently on rotation. Rotating any credential re-wraps only its own slot, so password changes can't orphan entries or other credentials. Login capture/fill runs in the page's isolated world — the site cannot observe it. Fills use native setters so frameworks like React register the input. Auto-locks after configurable inactivity (default 10 min, sliding window). **Interoperability**: imports CSV exports from KeePassXC, Chrome/Edge, Firefox, Bitwarden and LastPass (BOM/TSV tolerant, header-mapped, deduplicated, previewed before commit) and exports its own JSON or KeePassXC-compatible CSV. The login handler is switchable — built-in vault, a third-party extension, or off — and capture/fill both honor the choice.
- **Recovery credentials**: a 256-bit recovery key shown once at setup (never stored — verifier + wrap only), plus a **revocable emailed recovery code** — same strength, meant to be mailed to yourself, and individually revocable/rotatable from Settings.
- **Cryptographic two-factor unlock** (optional): the data key is XOR-split — the master password wraps share A, secondary secrets wrap share B. No single credential — password, recovery key, or emailed code — can reconstruct it. An `emergencyWrap` holds the data key under `H(recovery ‖ email)` so a forgotten password resets only by presenting BOTH secondaries. Enforced in the key wrapping, not the UI — flipping the flag in the vault file yields nothing.
- **Unlock alerts**: every unlock/reset attempt (success or failure) fires a fire-and-forget POST to a user-configured webhook — event + outcome only, never secrets. Real signal with zero infrastructure; it alerts, it cannot block (blocking needs a server).
- **Remembered unlock** (opt-in): "Stay unlocked on this device" wraps the data key with the OS keystore (safeStorage — DPAPI on Windows) and re-feeds it on boot. Explicitly a trade-off: anything running under the logged-in account can unwrap it, so it is off by default, cleared on manual lock or reset, and cryptographically refused while two-factor unlock is enabled (a remembered key would bypass the second credential).
- **Total reset**: if all credentials are lost, the vault cannot be opened — by design. The only way out is a full wipe (`Reset vault` in Settings, typed-confirmation) that deletes entries, cards and wrap slots so a fresh vault can be initialized. The wipe itself fires the webhook alert.
- **Card wallet**: separate salt + separate password. Cards are **masked by default** — listing never returns full PAN; every reveal re-authenticates; autofill exists only inside a 3-minute window after explicit unlock. Card brand detection is prefix-only and local.

## 8. Extensions (`.secx`)

First-party format — `{name, version, description, matches, code}` — executed in the page's main world on DOM-ready for URL globs. Deliberately not Chrome-MV-compatible: a narrower surface is a smaller attack surface.

## 9. Site safety transparency

The 🛡 sheet explains per-site: encryption, Tor-vs-direct, trust status, AI verdicts, and what was checked — phrased to inform rather than alarm ("a green result means *nothing found*, not *guaranteed safe*"). Users can vote on whether they feel safe (stored locally; the API shape supports a hosted aggregation backend later).

## 10. Threat model — what this does and does not defend against

**Defends**: known tracker/malware infrastructure, plain-HTTP downgrade, IP/WebRTC/DNS leaks under Tor, fingerprinting vectors we control, drive-by permission/passkey prompts, credential theft via vault isolation, cross-site session correlation via containers, a compromised renderer (sandboxed).

**Does not defend**:
- **Novel phishing on clean domains** — heuristics + small local model catch obvious cases; this is a real gap every browser shares.
- **Browser-engine exploits** — Electron trails Chromium stable releases; a 0-day in Chromium is a risk until an Electron update ships.
- **A fully compromised OS** — malware on the host can read userData; the vault's encryption-at-rest resists offline theft, not a live-keylogger host.
- **Traffic analysis at nation-state scale** — Tor resists most observers; a global passive adversary is beyond any app's scope.
- **The local model is advisory** — it can escalate, never weaken. A wrong "safe" verdict from the model changes nothing because heuristics already gated the page.

## 11. Honest comparison

| Area | This browser | Brave |
|---|---|---|
| Tor | All-traffic, rotation, verified exit, bridges, kill switch | Private-window-only, no verification |
| AI privacy | Local inference, on-device | Cloud assistant (different feature) |
| Blocklist | ~300k domains, weekly upstream sync | ~100k+ (uBO-derived) |
| Engine patch cadence | Electron (trails) | Chromium stable (same-day) |
| Auditing | None (small codebase) | Multiple audits, bug bounty |
| Extension ecosystem | `.secx` (own) | Chrome Web Store |

Verdict: a hardened anonymity/privacy tool; not yet a general-purpose Brave replacement — the biggest gaps are engine patch cadence, third-party audit, and extension breadth.

## 12. Data flows (complete list of outbound connections)

| Destination | Purpose | When |
|---|---|---|
| `check.torproject.org` | Tor verification | On Tor enable, watchdog, deep check |
| `api.ipify.org`, `ip-api.com` | Exit/real IP comparison | Tor check, deep check |
| `127.0.0.1:11434` | Ollama inference | AI features only |
| `127.0.0.1:5005` | Local backend API | Always (loopback only) |
| `bridges.torproject.org` snowflake fronts | Bridge rendezvous | Only when Snowflake mode set |
| `github.com` / `objects.githubusercontent.com` | Auto-update check + download | App start |
| `raw.githubusercontent.com` | Blocklist upstream sync | Startup, weekly cadence |
| User-configured webhook URL | Vault-unlock alert events | Only if configured — unlock/reset attempts |

No analytics, no telemetry, no beacons of our own. The update check sends only a version comparison; the blocklist sync is a plain GET; the alert webhook goes to your endpoint, not ours.

## 13. Legal & licensing

First-run consent gate (accept-or-quit, version-pinned re-acceptance). AS-IS/no-warranty terms, limitation of liability, and honest disclosure that detection is probabilistic. Third-party components (Electron/Chromium, Tor, Ollama, EasyList/EasyPrivacy/HaGeZi lists) are under their own licenses — see `NOTICE.md`.
