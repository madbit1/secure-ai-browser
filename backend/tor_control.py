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


@dataclass
class TorState:
    process: subprocess.Popen | None = None


state = TorState()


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
    data_dir = os.path.join(_here(), 'tor-data')
    os.makedirs(data_dir, exist_ok=True)
    args = [
        tor_bin,
        '--SocksPort', f'{SOCKS_HOST}:{SOCKS_PORT}',
        '--ControlPort', f'{CONTROL_HOST}:{CONTROL_PORT}',
        '--CookieAuthentication', '1',
        '--DataDirectory', data_dir,
        '--GeoIPFile', os.path.join(_here(), 'data', 'geoip'),
        '--GeoIPv6File', os.path.join(_here(), 'data', 'geoip6'),
    ]
    try:
        log_file = open(os.path.join(data_dir, 'tor.log'), 'ab')
        state.process = subprocess.Popen(
            args, stdout=log_file, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0,
        )
    except Exception:
        return False
    return _wait_for_socks()


def stop_tor() -> bool:
    if state.process and state.process.poll() is None:
        state.process.terminate()
        try:
            state.process.wait(timeout=10)
        except Exception:
            state.process.kill()
    state.process = None
    return not _socks_open() or True


def _control_reply(sock: socket.socket) -> str:
    buf = b""
    while b"\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "replace")


def new_identity() -> bool:
    """Ask tor for a fresh circuit (SIGNAL NEWNYM) via the control port."""
    cookie_path = os.path.join(_here(), 'tor-data', 'control_auth_cookie')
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
            sock.sendall(b"SIGNAL NEWNYM\r\n")
            if "250" not in _control_reply(sock):
                return False
            sock.sendall(b"QUIT\r\n")
        return True
    except OSError:
        return False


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
