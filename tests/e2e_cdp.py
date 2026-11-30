"""CDP-basiertes Browser-E2E-Harness für P35.

Es gibt in dieser Umgebung kein Playwright/Selenium und kein Node. Stattdessen
wird ein echter Chromium-Prozess mit Remote-Debugging gestartet und über das
Chrome DevTools Protocol (Python ``websockets``) gesteuert. Alle Assertions
laufen gegen den echten Browser, die echte API und eine isolierte SOC-DB.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from websockets.sync.client import connect

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = Path(os.getenv("SOC_E2E_EVIDENCE", "/tmp/opencode/p35-evidence"))
BROWSER_CANDIDATES = (
    "google-chrome", "chromium", "chromium-browser", "chrome",
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def find_browser() -> str:
    configured = os.getenv("SOC_E2E_BROWSER")
    if configured:
        path = shutil.which(configured) or (configured if Path(configured).is_file() else "")
        if not path:
            raise RuntimeError(f"SOC_E2E_BROWSER={configured!r} ist kein ausführbarer Browser")
        return path
    for name in BROWSER_CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    raise RuntimeError(
        "Kein Chrome/Chromium gefunden. P35-E2E benötigt einen echten Browser "
        "(SOC_E2E_BROWSER kann einen Pfad setzen)."
    )


def wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001 - Startphase, jede Ursache ist relevant
            last = str(exc)
        time.sleep(0.15)
    raise RuntimeError(f"{url} wurde innerhalb von {timeout}s nicht erreichbar: {last}")


class CDPSession:
    """Kleiner synchroner CDP-Client mit persistentem Event-Puffer."""

    def __init__(self, websocket_url: str, timeout: float = 30.0):
        self.timeout = timeout
        # websockets 17 erwartet ohne legacy=True die Context-Manager-Form;
        # der CDP-Client wird hier aber über die gesamte Testsitzung genutzt.
        self.ws = connect(websocket_url, open_timeout=timeout, close_timeout=5,
                          max_size=20 * 1024 * 1024, legacy=True)
        self.events: list[dict[str, Any]] = []
        self._next_id = 0

    def send(self, method: str, params: dict[str, Any] | None = None,
             timeout: float | None = None) -> dict[str, Any]:
        self._next_id += 1
        message_id = self._next_id
        self.ws.send(json.dumps({"id": message_id, "method": method,
                                 "params": params or {}}))
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"CDP {method} antwortete nicht innerhalb des Timeouts")
            message = json.loads(self.ws.recv(timeout=remaining))
            if message.get("id") == message_id:
                if "error" in message:
                    raise RuntimeError(f"CDP {method}: {message['error']}")
                return message.get("result", {})
            self.events.append(message)

    def wait_event(self, method: str, predicate: Callable[[dict[str, Any]], bool] | None = None,
                   timeout: float = 15.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        predicate = predicate or (lambda _: True)
        while True:
            for event in self.events:
                if event.get("method") == method and predicate(event.get("params", {})):
                    return event
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"CDP-Event {method} nicht innerhalb von {timeout}s gesehen")
            self.events.append(json.loads(self.ws.recv(timeout=remaining)))

    def evaluate(self, expression: str, await_promise: bool = True) -> Any:
        result = self.send("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
            "userGesture": True,
        })
        if "exceptionDetails" in result:
            detail = result["exceptionDetails"]
            text = detail.get("text", "")
            exception = detail.get("exception", {}).get("description", "")
            raise AssertionError(f"JavaScript-Fehler: {text} {exception}".strip())
        return result.get("result", {}).get("value")

    def wait_true(self, expression: str, timeout: float = 20.0, label: str = "") -> None:
        millis = int(timeout * 1000)
        wrapped = (
            "new Promise(resolve => { const start = Date.now();"
            f" const t = setInterval(() => {{ if ({expression}) {{ clearInterval(t); resolve(true); }}"
            f" else if (Date.now() - start > {millis}) {{ clearInterval(t); resolve(false); }} }}, 50); }})"
        )
        if self.evaluate(wrapped) is not True:
            raise AssertionError(f"Bedingung nicht erfüllt: {label or expression}")

    def navigate(self, url: str, timeout: float = 30.0) -> None:
        self.send("Page.navigate", {"url": url}, timeout=timeout)
        self.wait_true("document.readyState === 'complete'", timeout=timeout,
                       label=f"readyState nach {url}")

    def screenshot(self, name: str) -> Path:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        data = self.send("Page.captureScreenshot", {"format": "png"})["data"]
        path = EVIDENCE_DIR / name
        path.write_bytes(base64.b64decode(data))
        assert path.stat().st_size > 1000, f"Screenshot {name} ist leer"
        return path

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:  # noqa: BLE001 - Cleanup darf den Test nicht überlagern
            pass


class BrowserEnv:
    """Startet eine isolierte SOC-Instanz und einen echten Chromium-Prozess."""

    def __init__(self) -> None:
        self.root = ROOT
        self.data_dir = Path(tempfile.mkdtemp(prefix="soc-p35-e2e-"))
        self.app_port = free_port()
        self.cdp_port = free_port()
        self.app_url = f"http://127.0.0.1:{self.app_port}/"
        self.admin_password = "E2ETestAdminPassw0rd!"
        self._logs: list[Path] = []
        self._processes: list[subprocess.Popen[bytes]] = []
        self._cdp: list[CDPSession] = []

    def _spawn(self, command: list[str], env: dict[str, str], name: str) -> subprocess.Popen[bytes]:
        log_path = self.data_dir / f"{name}.log"
        handle = log_path.open("wb")
        self._logs.append(log_path)
        process = subprocess.Popen(command, cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
                                   stdout=handle, stderr=subprocess.STDOUT, start_new_session=True)
        self._processes.append(process)
        return process

    def __enter__(self) -> "BrowserEnv":
        env = os.environ.copy()
        env.update({
            "PYTHONPATH": str(ROOT),
            "SOC_DATA_DIR": str(self.data_dir / "data"),
            "SOC_ADMIN_USER": "admin",
            "SOC_ADMIN_PASSWORD": self.admin_password,
            "SOC_JWT_SECRET": "p35-e2e-only-jwt-secret",
            "SOC_DEMO_ALLOWED": "1",
            "SOC_SYSLOG_ENABLED": "0",
            "SOC_AI_ENABLED": "0",
            "SOC_AI_ALLOW_EXTERNAL": "0",
            "SOC_AI_ALLOW_PRIVATE": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        self._spawn([sys.executable, "-m", "uvicorn", "soc.app:app",
                     "--host", "127.0.0.1", "--port", str(self.app_port),
                     "--log-level", "warning"], env, "uvicorn")
        wait_http(f"http://127.0.0.1:{self.app_port}/api/health/live")

        browser = find_browser()
        chrome_env = env.copy()
        chrome_env.pop("PYTHONPATH", None)
        self._spawn([browser, "--headless=new", "--no-sandbox", "--disable-gpu",
                     "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
                     "--disable-background-networking", "--remote-allow-origins=*",
                     f"--remote-debugging-port={self.cdp_port}",
                     f"--user-data-dir={self.data_dir / 'chrome'}",
                     "--window-size=1280,800", "about:blank"], chrome_env, "chromium")
        wait_http(f"http://127.0.0.1:{self.cdp_port}/json/version")
        return self

    def open_page(self) -> CDPSession:
        url = f"http://127.0.0.1:{self.cdp_port}/json/new?about:blank"
        request = urllib.request.Request(url, method="PUT")
        with urllib.request.urlopen(request, timeout=15) as response:
            target = json.load(response)
        session = CDPSession(target["webSocketDebuggerUrl"])
        self._cdp.append(session)
        session.send("Page.enable")
        session.send("Runtime.enable")
        session.send("Network.enable")
        session.navigate(self.app_url)
        session.wait_true("!!document.querySelector('#login-form')", label="Login-Formular geladen")
        # Jeder Test beginnt ohne Token: das Chrome-Profil wird zwischen den
        # Seiten geteilt, localStorage würde sonst den nächsten Test
        # automatisch anmelden und den echten Login-Pfad überspringen.
        session.evaluate("localStorage.clear()")
        session.navigate(self.app_url)
        session.wait_true("!!document.querySelector('#login-form')", label="Login-Formular nach Reset")
        return session

    def close_page(self, session: CDPSession) -> None:
        try:
            session.close()
        finally:
            if session in self._cdp:
                self._cdp.remove(session)

    def logs(self) -> str:
        return "\n".join(path.read_text(encoding="utf-8", errors="replace")
                         for path in self._logs if path.exists())

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        for session in list(self._cdp):
            session.close()
        for process in self._processes:
            if process.poll() is None:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                    process.wait(timeout=10)
        if exc_type is not None:
            print(f"[P35-E2E] Fehler-Kontext ({exc_type.__name__}: {exc})\n{self.logs()[-4000:]}",
                  file=sys.stderr)


def login(session: CDPSession, password: str, username: str = "admin") -> None:
    """Füllt das echte Formular und löst ein echtes submit-Event aus."""
    session.evaluate("""(() => {
      const set = (sel, value) => {
        const el = document.querySelector(sel);
        el.value = value;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      };
      set('#login-user', %s);
      set('#login-pass', %s);
      set('#login-mfa', '');
      set('#login-recovery', '');
      document.querySelector('#login-form').requestSubmit();
      return true;
    })()""" % (json.dumps(username), json.dumps(password)))
    session.wait_true("!document.querySelector('#app-shell').classList.contains('hidden')",
                      label="Shell nach Login sichtbar")
