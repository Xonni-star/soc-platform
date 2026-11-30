"""P35 – echte Browser-E2E-Tests gegen die laufende SOC-App.

Kein DOM-Stub, kein Skip, kein xfail: Chromium wird real gestartet, die
FastAPI-App läuft in einem separaten Prozess mit eigenem ``SOC_DATA_DIR``,
und alle Prüfungen lesen den Zustand des echten Browsers per CDP aus.
"""
from __future__ import annotations

import json

import pytest

from e2e_cdp import BrowserEnv, login

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def env():
    with BrowserEnv() as browser_env:
        yield browser_env


@pytest.fixture
def page(env):
    session = env.open_page()
    try:
        yield session
    finally:
        env.close_page(session)


def _logged_in(page, env) -> None:
    login(page, env.admin_password)
    page.wait_true("document.querySelector('#main').innerText.length > 100",
                   label="Dashboard-Inhalt aus der API")


def test_login_screen_is_real_and_rejects_wrong_password(page, env):
    assert page.evaluate("!document.querySelector('#login-screen').classList.contains('hidden')")
    assert page.evaluate("document.querySelector('#app-shell').classList.contains('hidden')")
    page.evaluate("""(() => {
      document.querySelector('#login-user').value = 'admin';
      document.querySelector('#login-pass').value = 'falsches-passwort';
      document.querySelector('#login-form').requestSubmit();
      return true;
    })()""")
    page.wait_true("(document.querySelector('#login-error').textContent || '').trim().length > 0",
                   label="Fehlermeldung bei falschem Passwort")
    assert page.evaluate("document.querySelector('#app-shell').classList.contains('hidden')")
    assert page.evaluate("localStorage.getItem('soc-token') === null")


def test_login_creates_session_in_real_browser(page, env):
    login(page, env.admin_password)
    assert page.evaluate("(localStorage.getItem('soc-token') || '').length > 100")
    assert page.evaluate("document.querySelector('#user-name').textContent").strip()
    assert page.evaluate("document.querySelector('#login-screen').classList.contains('hidden')")
    shot = page.screenshot("01-login-shell.png")
    assert shot.exists()


def test_navigation_changes_view_breadcrumb_and_active_link(page, env):
    _logged_in(page, env)
    page.evaluate("document.querySelector('nav a[data-view=\"alarms\"]').click()")
    page.wait_true("location.hash === '#alarms' && "
                   "document.querySelector('#main').innerText.length > 50",
                   label="Alarmzentrale gerendert")
    assert page.evaluate("document.title") == "Alarmzentrale · SecurityOps SOC"
    assert page.evaluate("document.querySelector('nav a[data-view=\"alarms\"]').classList.contains('active')")
    assert "Keine Berechtigung" not in page.evaluate("document.querySelector('#main').innerText")
    page.screenshot("02-alarms-view.png")


def test_dashboard_renders_data_from_the_api(page, env):
    _logged_in(page, env)
    text = page.evaluate("document.querySelector('#main').innerText")
    assert "SOC Lagebild" in text
    assert "AKTIVE DATENQUELLEN" in text
    assert "SYSTEMVERFÜGBARKEIT" in text
    assert len(text) > 500


def test_live_websocket_connects_and_authenticates(page, env):
    _logged_in(page, env)
    page.evaluate("document.querySelector('nav a[data-view=\"live\"]').click()")
    page.wait_true("!!document.querySelector('#live-socket-text')", label="Live-Ansicht geladen")
    page.wait_true("document.querySelector('#live-socket-text').textContent.includes('verbunden')",
                   label="WebSocket verbunden")
    created = [event["params"] for event in page.events
               if event.get("method") == "Network.webSocketCreated"
               and str(event.get("params", {}).get("url", "")).endswith("/ws/live")]
    assert created, "kein echter WebSocket zur /ws/live im CDP-Netzwerk-Log"
    sent = [event["params"].get("response", {}).get("payloadData", "")
            for event in page.events if event.get("method") == "Network.webSocketFrameSent"]
    auth_frames = [json.loads(payload) for payload in sent
                   if payload.startswith("{") and json.loads(payload).get("type") == "auth"]
    assert auth_frames, "keine auth-Nachricht über den WebSocket gesendet"
    assert auth_frames[0]["token"] == page.evaluate("localStorage.getItem('soc-token')")


def test_logout_clears_token_and_returns_to_login(page, env):
    _logged_in(page, env)
    page.evaluate("document.querySelector('#logout-btn').click()")
    page.wait_true("!document.querySelector('#login-screen').classList.contains('hidden')",
                   label="Login nach Abmeldung")
    assert page.evaluate("localStorage.getItem('soc-token') === null")
    assert page.evaluate("document.querySelector('#app-shell').classList.contains('hidden')")
    assert page.evaluate("document.querySelector('#login-pass').value") == ""


def test_layout_has_no_horizontal_overflow_on_desktop_and_mobile(page, env):
    page.send("Emulation.setDeviceMetricsOverride",
              {"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True})
    page.evaluate("localStorage.clear()")
    page.navigate(env.app_url)
    page.wait_true("!!document.querySelector('#login-form')", label="Login mobil geladen")
    login_metrics = page.evaluate(
        "({width: window.innerWidth, scroll: document.documentElement.scrollWidth})")
    assert login_metrics["width"] == 390
    assert login_metrics["scroll"] <= 391
    page.screenshot("03-mobile-login.png")

    _logged_in(page, env)
    app_metrics = page.evaluate(
        "({width: window.innerWidth, scroll: document.documentElement.scrollWidth})")
    assert app_metrics["width"] == 390
    assert app_metrics["scroll"] <= 391
    page.screenshot("04-mobile-shell.png")

    page.send("Emulation.setDeviceMetricsOverride",
              {"width": 1280, "height": 800, "deviceScaleFactor": 1, "mobile": False})
    page.wait_true("window.innerWidth === 1280", label="Desktop-Viewport wiederhergestellt")
    desktop_metrics = page.evaluate(
        "({width: window.innerWidth, scroll: document.documentElement.scrollWidth})")
    assert desktop_metrics["scroll"] <= 1281
