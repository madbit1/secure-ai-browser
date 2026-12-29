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

## 5. Fingerprinting resistance

Applied at document-start in the page's isolated world (invisible to page scripts):

- Canvas/WebGL/audio-context output perturbation (seeded per session — consistent, not noisy-random which is itself a signal)
- `navigator.*` normalization: `language`/`languages`, `userAgentData` brands, `hardwareConcurrency`, `deviceMemory`, plugins
- Timezone spoofed to UTC; `Intl` locale resolution returns `en-US`
- Screen/window metric normalization
- Client Hints sent *consistently* as Chrome (an empty hint set under a Chrome UA is itself a bot signature)
- WebAuthn: `credentials.get()` requires a user gesture (spec-correct; kills drive-by passkey prompts)

## 6. Blocking

- **234,000+ domains** merged from EasyList, EasyPrivacy and the HaGeZi threat-intelligence feed — served by the local backend (`/blocklist`, `/blocklist/hosts`, `/plugins`) so other tools can consume the same list.
- Suffix-walk Set lookup: every hostname is checked in O(domain labels) — constant at any list size.
- HTTPS-Only: navigations and subresources auto-upgrade `http→https`; `.onion` and localhost are exempt (Tor hidden services are already end-to-end encrypted; upgrading would break them).

## 7. Vaults

- **Password vault**: AES-256-GCM, key derived (PBKDF2) from master password + unique salt. Login capture/fill runs in the page's isolated world — the site cannot observe it. Fills use native setters so frameworks like React register the input. Auto-locks after configurable inactivity (default 10 min, sliding window).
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
| Blocklist | ~235k domains | ~100k+ (uBO-derived) |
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

No analytics, no telemetry, no update beacons.

## 13. Legal & licensing

First-run consent gate (accept-or-quit, version-pinned re-acceptance). AS-IS/no-warranty terms, limitation of liability, and honest disclosure that detection is probabilistic. Third-party components (Electron/Chromium, Tor, Ollama, EasyList/EasyPrivacy/HaGeZi lists) are under their own licenses — see `NOTICE.md`.
