from fastapi import FastAPI, Request
from pydantic import BaseModel
from .emailer import EmailRequest, send_email
from .tor_control import start_tor, stop_tor, tor_status, new_identity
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


# Used by the app's security tests to verify outgoing request headers
# (UA normalization, Client Hints stripping, Accept-Language).
@app.get("/echo-headers")
def echo_headers(request: Request):
    return {"headers": dict(request.headers)}


if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=5005, reload=False)


