# Security Model

## Pre-navigation gate

Every `http(s)` navigation is intercepted in `will-navigate` **before any page bytes load**:

1. Scheme upgrade (HTTPS-Only, `.onion`/`localhost` exempt)
2. Blocklist check on the main frame
3. AI/heuristic verdict
4. Risky + untrusted → warning interstitial instead of the page

The interstitial offers three exits: **Leave**, **Proceed once** (one-shot pass, warns again next visit), or **Trust & proceed** (persistent trust list — still scanned every visit, only downgraded to a badge warning).

## Kill switch

Tor mode re-verifies the exit path on a timer. Verification failure → all traffic stops. The design goal is *fail closed*: a broken tunnel shows an error, never a real-IP leak.

## Trust list

`trust_list.json` in userData. Trust is not a scan bypass — it only changes the consequence from interstitial to warning. Manage in Settings → Security.

## What we can't do

- A green check means *nothing detected*, not *guaranteed safe*.
- Zero-day / social-engineering attacks can pass every automated check.
- Tor anonymity depends on Tor itself; this app adds the kill switch and verification, not a new anonymity layer.
