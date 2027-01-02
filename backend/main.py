from fastapi import FastAPI, Request
from pydantic import BaseModel
from .emailer import EmailRequest, send_email
from .tor_control import (
    start_tor, stop_tor, tor_status, new_identity,
    bridge_status, load_bridge_config, save_bridge_config,
    circuit_hops,
)
import uvicorn

app = FastAPI(title="Secure AI Browser Backend")


class ScanResult(BaseModel):
    ok: bool
    issues: list[str] = []
    protections: list[str] = []


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/scan/active", response_model=ScanResult)
def scan_active():
    # Placeholder for real AI agent; return safe defaults
    return ScanResult(
        ok=True,
        issues=[],
        protections=[
            "tor-proxy-check",
            "tracking-blocklists",
            "webrtc-ip-leak-protection",
            "randomized-ua",
        ],
    )


@app.post("/mail/send")
def mail_send(req: EmailRequest):
    ok = send_email(req)
    return {"ok": ok}


@app.get("/tor/status")
def tor_get_status():
    return tor_status()


@app.post("/tor/start")
def tor_start():
    ok = start_tor()
    return {"ok": ok}


@app.post("/tor/stop")
def tor_stop():
    ok = stop_tor()
    return {"ok": ok}


@app.post("/tor/newnym")
def tor_newnym():
    ok = new_identity()
    return {"ok": ok}


@app.get("/tor/circuit")
def tor_circuit():
    """Live circuit hops (guard/middle/exit fingerprints) from the control port."""
    return circuit_hops()


class BridgeConfig(BaseModel):
    mode: str = "none"
    bridges: list[str] = []


@app.get("/tor/bridges")
def tor_bridges_get():
    return bridge_status() | {"config": load_bridge_config()}


@app.post("/tor/bridges")
def tor_bridges_set(cfg: BridgeConfig):
    return save_bridge_config(cfg.mode, cfg.bridges)


# Used by the app's security tests to verify outgoing request headers
# (UA normalization, Client Hints stripping, Accept-Language).
@app.get("/echo-headers")
def echo_headers(request: Request):
    return {"headers": dict(request.headers)}


# --- Shared protection list API ---
# The same curated list that powers the app's request blocker, exposed
# so other browsers/tools can consume it.
import json as _json
from pathlib import Path as _Path

_LIST_PATH = _Path(__file__).parent / "plugin_list.json"


def _load_list():
    try:
        return _json.loads(_LIST_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {"lists": {}}


@app.get("/plugins")
def get_plugins():
    """Full structured protection list (grouped)."""
    return _load_list()


@app.get("/blocklist")
def get_blocklist():
    """Flat unique domain list for any blocker to consume."""
    data = _load_list()
    domains = sorted({
        d for group in data.get("lists", {}).values() for d in group
    })
    return {"version": data.get("version"), "count": len(domains), "domains": domains}


@app.get("/blocklist/hosts")
def get_blocklist_hosts():
    """Hosts-file format — importable into other browsers, uBlock custom
    filters, or DNS-level blockers (pi-hole style)."""
    data = _load_list()
    domains = sorted({
        d for group in data.get("lists", {}).values() for d in group
    })
    lines = ["# Secure AI Browser blocklist v%s" % data.get("version", "?")]
    lines += ["0.0.0.0 " + d for d in domains]
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("\n".join(lines))


# --- Site safety votes ---
# Per-device votes on whether a site feels safe. Stored locally; the API
# shape is host-ready so a real deployment could aggregate across users.
# Writable state belongs in the per-user data root, never beside the
# install — Program Files is read-only to the unelevated browser.
def _user_data_dir() -> _Path:
    import os as _os
    d = _os.environ.get('SAB_DATA_DIR')
    if d:
        return _Path(d)
    if _os.name == 'nt':
        return _Path(_os.environ.get('APPDATA') or str(_Path(__file__).parent)) / 'secure-ai-browser'
    return _Path(_os.path.expanduser('~')) / '.config' / 'secure-ai-browser'


_VOTES_PATH = _user_data_dir() / "votes.json"


def _load_votes():
    try:
        return _json.loads(_VOTES_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_votes(data):
    _VOTES_PATH.parent.mkdir(parents=True, exist_ok=True)
    _VOTES_PATH.write_text(_json.dumps(data, indent=2), encoding="utf-8")


class Vote(BaseModel):
    vote: str  # "safe" | "unsafe"


@app.get("/votes/{domain}")
def get_votes(domain: str):
    v = _load_votes().get(domain.lower(), {})
    return {"domain": domain.lower(), "safe": v.get("safe", 0),
            "unsafe": v.get("unsafe", 0), "mine": v.get("mine")}


@app.post("/votes/{domain}")
def cast_vote(domain: str, body: Vote):
    domain = domain.lower()
    vote = "safe" if body.vote == "safe" else "unsafe"
    data = _load_votes()
    entry = data.setdefault(domain, {"safe": 0, "unsafe": 0, "mine": None})
    # Re-voting the same way is a no-op; changing a vote moves the tally
    if entry.get("mine") != vote:
        if entry.get("mine"):
            entry[entry["mine"]] = max(0, entry.get(entry["mine"], 0) - 1)
        entry[vote] = entry.get(vote, 0) + 1
        entry["mine"] = vote
        _save_votes(data)
    return get_votes(domain)


@app.delete("/votes/{domain}")
def retract_vote(domain: str):
    domain = domain.lower()
    data = _load_votes()
    entry = data.get(domain)
    if entry and entry.get("mine"):
        entry[entry["mine"]] = max(0, entry.get(entry["mine"], 0) - 1)
        entry["mine"] = None
        _save_votes(data)
    return get_votes(domain)


if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=5005, reload=False)


