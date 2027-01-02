import json
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass

SOCKS_HOST = "127.0.0.1"
SOCKS_PORT = 9050
CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 9051
START_TIMEOUT_SECONDS = 120

# Snowflake needs no custom bridge lines — these are the public brokers
# shipped by Tor Browser (STUN + domain-fronted rendezvous).
SNOWFLAKE_BRIDGES = [
    "snowflake 192.0.2.3:2 2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "url=https://1098762253.rsc.cdn77.org fronts=www.cdn77.com,www.phpmyadmin.net "
    "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,"
    "stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,"
    "stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,"
    "stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA "
    "fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA "
    "url=https://1098762253.rsc.cdn77.org fronts=www.cdn77.com,www.phpmyadmin.net "
    "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,"
    "stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,"
    "stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,"
    "stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
]


@dataclass
class TorState:
    process: subprocess.Popen | None = None


state = TorState()


def _user_data_dir() -> str:
    # Mutable state (tor-data, tor.log, tor-config.json) can NOT live beside
    # the install: in per-machine installs that's Program Files, which is
    # read-only to the unelevated browser — tor died with a 500 on start.
    # Match Electron's userData root so all app state is in one place.
    d = os.environ.get('SAB_DATA_DIR')
    if d:
        return d
    if os.name == 'nt':
        return os.path.join(os.environ.get('APPDATA') or _here(), 'secure-ai-browser')
    return os.path.join(os.path.expanduser('~'), '.config', 'secure-ai-browser')


def _here() -> str:
    return os.path.dirname(os.path.abspath(__file__))


def get_tor_binary_path() -> str | None:
    # Prefer bundled tor in backend/tor/
    here = _here()
    win_path = os.path.join(here, 'tor', 'tor.exe')
    nix_path = os.path.join(here, 'tor', 'tor')
    if os.path.isfile(win_path):
        return win_path
    if os.path.isfile(nix_path):
        return nix_path
    # fallback to PATH
    return 'tor'


def get_pt_binary_path() -> str | None:
    # lyrebird provides obfs4/webtunnel/snowflake/scramblesuit
    here = _here()
    win_path = os.path.join(here, 'tor', 'pluggable_transports', 'lyrebird.exe')
    nix_path = os.path.join(here, 'tor', 'pluggable_transports', 'lyrebird')
    if os.path.isfile(win_path):
        return win_path
    if os.path.isfile(nix_path):
        return nix_path
    return None


def _config_path() -> str:
    return os.path.join(_user_data_dir(), 'tor-config.json')


def load_bridge_config() -> dict:
    """mode: none | obfs4 | snowflake | webtunnel | custom; bridges: raw lines"""
    try:
        with open(_config_path(), 'r', encoding='utf-8') as f:
            cfg = json.load(f)
            if isinstance(cfg, dict):
                return {
                    "mode": cfg.get("mode", "none"),
                    "bridges": cfg.get("bridges", []) or [],
                }
    except (OSError, ValueError):
        pass
    return {"mode": "none", "bridges": []}


def save_bridge_config(mode: str, bridges: list) -> dict:
    mode = (mode or "none").strip().lower()
    if mode not in ("none", "obfs4", "snowflake", "webtunnel", "custom"):
        return {"ok": False, "error": f"unknown mode '{mode}'"}
    clean = []
    for b in bridges or []:
        line = str(b).strip()
        if not line:
            continue
        # Only plausible bridge lines make it to the torrc args
        if line.lower().startswith(("obfs4 ", "webtunnel ", "snowflake ", "scramblesuit ")) \
                or (line.count(".") >= 3 and ":" in line):
            clean.append(line)
    cfg = {"mode": mode, "bridges": clean}
    with open(_config_path(), 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2)
    return {"ok": True, "config": cfg, "needs_restart": _socks_open()}


def bridge_status() -> dict:
    cfg = load_bridge_config()
    return {
        "pt_available": get_pt_binary_path() is not None,
        "mode": cfg["mode"],
        "bridges": len(cfg["bridges"]),
        "active": cfg["mode"] != "none",
    }


def _socks_open(timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout=timeout):
            return True
    except OSError:
        return False


def _control_open(timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_socks(timeout: float = START_TIMEOUT_SECONDS) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _socks_open():
            return True
        if state.process and state.process.poll() is not None:
            return False
        time.sleep(0.5)
    return False


def start_tor() -> bool:
    if _socks_open():
        return True
    if state.process and state.process.poll() is None:
        return _wait_for_socks()
    tor_bin = get_tor_binary_path()
    data_dir = os.path.join(_user_data_dir(), 'tor-data')
    args = [
        tor_bin,
        '--SocksPort', f'{SOCKS_HOST}:{SOCKS_PORT}',
        '--ControlPort', f'{CONTROL_HOST}:{CONTROL_PORT}',
        '--CookieAuthentication', '1',
        '--DataDirectory', data_dir,
        '--GeoIPFile', os.path.join(_here(), 'data', 'geoip'),
        '--GeoIPv6File', os.path.join(_here(), 'data', 'geoip6'),
    ]
    # Bridges / pluggable transports for censored networks
    cfg = load_bridge_config()
    if cfg["mode"] != "none":
        pt = get_pt_binary_path()
        if pt:
            args += [
                '--ClientTransportPlugin', f'obfs2,obfs3,obfs4,scramblesuit,webtunnel exec {pt}',
                '--ClientTransportPlugin', f'snowflake exec {pt}',
                '--UseBridges', '1',
            ]
            if cfg["mode"] == "snowflake":
                bridge_lines = SNOWFLAKE_BRIDGES
            else:
                bridge_lines = cfg["bridges"]
            for line in bridge_lines:
                args += ['--Bridge', line]
        else:
            sys.stderr.write("bridges configured but no pluggable transport binary found\n")
    try:
        os.makedirs(data_dir, exist_ok=True)
        log_file = open(os.path.join(data_dir, 'tor.log'), 'ab')
    except OSError as e:
        sys.stderr.write(f"tor start failed — cannot write data dir {data_dir}: {e}\n")
        return False
    try:
        state.process = subprocess.Popen(
            args, stdout=log_file, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0,
        )
    except Exception as e:
        # Swallowing this silent is what made the Program Files outage
        # invisible — the traceback is the whole diagnosis.
        sys.stderr.write(f"tor spawn failed: {e}\n")
        log_file.close()
        return False
    log_file.close()  # child holds its own dup of the fd
    return _wait_for_socks()


def _control_signal(sig: str) -> bool:
    """SIGNAL via control port with cookie auth — works even for a tor we
    did not spawn (backend restart orphans the process but not the cookie)."""
    cookie_path = os.path.join(_user_data_dir(), 'tor-data', 'control_auth_cookie')
    try:
        with open(cookie_path, 'rb') as f:
            cookie_hex = f.read().hex()
    except OSError:
        return False
    try:
        with socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=10) as sock:
            sock.sendall(f'AUTHENTICATE {cookie_hex}\r\n'.encode())
            if "250" not in _control_reply(sock):
                return False
            sock.sendall(f'SIGNAL {sig}\r\n'.encode())
            if "250" not in _control_reply(sock):
                return False
            sock.sendall(b"QUIT\r\n")
        return True
    except OSError:
        return False


def stop_tor() -> bool:
    if state.process and state.process.poll() is None:
        state.process.terminate()
        try:
            state.process.wait(timeout=10)
        except Exception:
            state.process.kill()
    elif _socks_open():
        # Orphaned tor (backend restarted while tor ran) — terminate it
        # through the control port, otherwise "tor off" does nothing.
        _control_signal('SHUTDOWN')
    state.process = None
    # tor takes a moment to release the SOCKS port after shutdown
    deadline = time.time() + 5
    while time.time() < deadline and _socks_open():
        time.sleep(0.3)
    return not _socks_open()


def _control_reply(sock: socket.socket) -> str:
    buf = b""
    while b"\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "replace")


def _control_getinfo(key: str) -> str | None:
    """One-shot GETINFO on the control port; returns the value or None."""
    cookie_path = os.path.join(_user_data_dir(), 'tor-data', 'control_auth_cookie')
    try:
        with open(cookie_path, 'rb') as f:
            cookie_hex = f.read().hex()
    except OSError:
        return None
    try:
        with socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=10) as sock:
            sock.sendall(f'AUTHENTICATE {cookie_hex}\r\n'.encode())
            if "250" not in _control_reply(sock):
                return None
            sock.sendall(f'GETINFO {key}\r\n'.encode())
            # Multi-line replies arrive as "250-<key>=..." lines terminated
            # by a lone "250 OK" — read until it appears.
            buf = ""
            while "250 OK" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk.decode("utf-8", "replace")
            sock.sendall(b"QUIT\r\n")
            return buf
    except OSError:
        return None


def circuit_hops() -> dict:
    """Return the hops of current built circuits: [[{fp, nickname, pos}…], …].

    `GETINFO circuit-status` lines look like:
      123 BUILT $FP1~Nick1,$FP2~Nick2,$FP3~Nick3 BUILD_FLAGS=… PURPOSE=GENERAL
    """
    raw = _control_getinfo('circuit-status')
    if not raw:
        return {"ok": False, "error": "control port unreachable"}
    circuits = []
    for line in raw.splitlines():
        line = line.strip()
        # Strip the "250-" / "250 " protocol prefix; only BUILT circuits.
        if " BUILT " not in line or "$" not in line:
            continue
        parts = line.split(" ")
        # find the hop list token — it's the one starting with $
        hops_token = next((p for p in parts if p.startswith("$")), None)
        if not hops_token:
            continue
        hops = []
        for i, hop in enumerate(hops_token.split(",")):
            hop = hop.strip()
            m = hop.lstrip("$").split("~")
            fp = m[0].split("=")[0].strip()
            nick = m[1].strip() if len(m) > 1 else ""
            if fp:
                hops.append({"fingerprint": fp, "nickname": nick,
                             "position": ["guard", "middle", "exit"][i] if i < 3 else f"hop{i+1}"})
        if hops:
            circuits.append(hops)
    return {"ok": True, "circuits": circuits}


def new_identity() -> bool:
    """Ask tor for a fresh circuit (SIGNAL NEWNYM) via the control port."""
    return _control_signal('NEWNYM')


def tor_status() -> dict:
    managed = state.process is not None and state.process.poll() is None
    running = managed or _socks_open()
    control = _control_open()
    return {
        "running": running,
        "managed": managed,
        "socks": f"{SOCKS_HOST}:{SOCKS_PORT}",
        "control": control,
    }
