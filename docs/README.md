# Secure AI Browser

A privacy-first desktop browser where protection is **verifiable, not promised**. Open source (MIT), no telemetry, no accounts.

- **Repo**: https://github.com/madbit1/secure-ai-browser
- **Site**: https://secure-ai-browser.hashpeekpower.workers.dev
- **Privacy policy**: https://secure-ai-browser.hashpeekpower.workers.dev/privacy
- **Whitepaper**: [WHITEPAPER.md](https://github.com/madbit1/secure-ai-browser/blob/main/WHITEPAPER.md)

## At a glance

| | |
|---|---|
| Engine | Chromium (Electron 31), sandboxed renderers |
| Platform | Windows 10/11, per-user install, no admin |
| Network | Direct, or Tor (Snowflake + obfs4 bridges) |
| AI | Optional, local-only via Ollama |
| Telemetry | **None** — only outbound calls are Tor verification endpoints |

## Wiki pages

- [[Features]] — every protection layer and what it actually does
- [[Security Model]] — the pre-navigation gate, kill switch, threat model
- [[Favorites & Productivity]] — favorites system, Ctrl+K launcher, containers
- [[FAQ]] — common questions and honest limits
