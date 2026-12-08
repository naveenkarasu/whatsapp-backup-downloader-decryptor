# Copyright 2026 wabdd contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The web UI server: its security checks, and the whole flow against a simulated Google server."""

import http.client
import json
import threading
import time

import pytest

from wabdd import credentials
from wabdd.wabackup import AuthError
from wabdd.web import plan, server, system

from .e2e_fixtures import SQLITE_HEADER, e2e_backup, make_key, sqlite_bytes
from .test_downloader import FakeResponse
from .test_e2e_scenarios import Server as FakeGoogle

KEY_HEX, KEY = make_key(1)
OTHER_HEX, _ = make_key(2)


def standard_files():
    return {
        "Databases/msgstore.db.crypt14": (b"crypt14" * 50, None),
        "Media/WhatsApp Images/IMG-1.jpg": (b"jpeg" * 300, None),
        "Media/WhatsApp Images/IMG-2.jpg": (b"jpeg2" * 300, None),
        "Media/WhatsApp Video/VID-1.mp4": (b"mp4" * 900, None),
        "Media/WhatsApp Voice Notes/202601/PTT-1.opus": (b"opus" * 100, None),
    }


@pytest.fixture
def google():
    files, _ = e2e_backup(KEY)
    return FakeGoogle({"111": ("key", files), "333": ("none", standard_files())})


@pytest.fixture
def app(tmp_path, monkeypatch, google):
    # Never touch the real credential store
    monkeypatch.setattr(credentials, "_keyring", lambda: None)
    opened = []
    monkeypatch.setattr(system, "open_path", lambda p: opened.append(p) or True)

    def fake_sign_in(email, oauth_token):
        from wabdd.auth import SignInError

        if oauth_token != "oauth2_4/good":
            raise SignInError("Google refused the sign-in (BadAuthentication).")
        return credentials.Credentials(email=email, master_token="mt", android_id="aid", auth_token="at")

    session = server.Session(
        settings=plan.Settings(tmp_path / "ui.json"),
        tokens_dir=tmp_path / "tokens",
        client_factory=lambda *a: google,
        sign_in_fn=fake_sign_in,
        job_options={"retry_delay": 0.01, "threads": 4},
    )
    srv = server.make_server(0, session)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    client = Client(srv)
    client.login()
    client.opened = opened
    yield client
    session.stopping.set()
    srv.shutdown()
    srv.server_close()


class Client:
    def __init__(self, srv):
        self.srv = srv
        self.host = f"127.0.0.1:{srv.port}"
        self.cookie = None

    def request(self, method, path, body=None, headers=None, cookie=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        h = {"Host": self.host}
        if cookie and self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        data = None if body is None else json.dumps(body).encode()
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        payload = r.read()
        conn.close()
        return r, payload

    def login(self):
        r, _ = self.request("GET", f"/?t={self.srv.launch_token}", cookie=False)
        assert r.status == 303
        self.cookie = r.getheader("Set-Cookie").split(";")[0]

    def post(self, path, body=None, expect=200):
        r, payload = self.request(
            "POST",
            path,
            body or {},
            {"Origin": f"http://{self.host}", "X-Wabdd": "1", "Content-Type": "application/json"},
        )
        data = json.loads(payload or b"{}")
        assert r.status == expect, (r.status, data)
        return data

    def state(self):
        r, payload = self.request("GET", "/api/state")
        assert r.status == 200
        return json.loads(payload)

    def wait_job(self, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.state()["job"]
            if job and job["state"] != "running":
                return job
            time.sleep(0.05)
        raise AssertionError("job did not finish")


# -- security ---------------------------------------------------------------------------------


def test_launch_link_sets_a_strict_cookie(app):
    r, _ = app.request("GET", f"/?t={app.srv.launch_token}", cookie=False)
    cookie = r.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert r.getheader("Location") == "/"


def test_wrong_launch_token_is_refused(app):
    r, _ = app.request("GET", "/?t=guess", cookie=False)
    assert r.status == 403
    assert r.getheader("Set-Cookie") is None


@pytest.mark.parametrize("path", ["/", "/api/state", "/static/app.js", "/api/events"])
def test_everything_needs_the_session_cookie(app, path):
    r, _ = app.request("GET", path, cookie=False)
    assert r.status == 403


def test_wrong_host_is_refused(app):
    # DNS rebinding: a page on evil.example resolving to 127.0.0.1 sends Host: evil.example
    r, _ = app.request("GET", "/api/state", headers={"Host": f"evil.example:{app.srv.port}"})
    assert r.status == 421


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": "https://evil.example", "X-Wabdd": "1", "Content-Type": "application/json"},
        {"Origin": "null", "X-Wabdd": "1", "Content-Type": "application/json"},
        {"Content-Type": "application/json", "X-Wabdd": "1"},
        {"Content-Type": "text/plain", "X-Wabdd": "1", "Origin": "http://127.0.0.1"},
    ],
)
def test_cross_site_posts_are_refused(app, headers):
    if headers.get("Origin") == "http://127.0.0.1":
        headers["Origin"] = f"http://127.0.0.1:{app.srv.port}"
    r, _ = app.request("POST", "/api/quit", {}, headers)
    assert r.status in (403, 415)
    r, _ = app.request("GET", "/api/state")
    assert r.status == 200  # still running


def test_security_headers(app):
    r, _ = app.request("GET", "/")
    csp = r.getheader("Content-Security-Policy")
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp
    assert r.getheader("X-Frame-Options") == "DENY"
    assert r.getheader("Referrer-Policy") == "no-referrer"


@pytest.mark.parametrize("path", ["/static/../server.py", "/static/..%2fserver.py", "/static/%2e%2e/plan.py"])
def test_static_files_stay_inside_the_static_folder(app, path):
    r, payload = app.request("GET", path)
    assert r.status == 404
    assert b"import" not in payload


def test_static_files_are_served(app):
    for path, kind in (
        ("/", "text/html"),
        ("/static/app.js", "javascript"),
        ("/static/img/step-agree.png", "image/png"),
    ):
        r, _ = app.request("GET", path)
        assert r.status == 200 and kind in r.getheader("Content-Type"), path


# -- sign in ----------------------------------------------------------------------------------


def test_sign_in_errors(app):
    data = app.post("/api/signin", {"email": "you@example.com", "oauth_token": "oauth2_4/expired"}, expect=401)
    assert data["code"] == "signin" and "BadAuthentication" in data["error"]
    data = app.post("/api/signin", {"email": "nope", "oauth_token": "oauth2_4/good"}, expect=400)
    assert data["code"] == "email"
    app.post("/api/plan", {}, expect=401)


def test_remembered_sign_in_resumes_and_sign_out_forgets(app, tmp_path):
    data = app.post("/api/signin", {"email": "you@example.com", "oauth_token": "oauth2_4/good", "remember": True})
    assert {b["id"] for b in data["backups"]} == {"111", "333"}
    assert app.state()["saved_email"] == "you@example.com"
    assert "oauth2" not in (tmp_path / "ui.json").read_text()  # only the email is in the settings

    data = app.post("/api/session/resume")
    assert data["email"] == "you@example.com"

    out = app.post("/api/signout")
    assert out["removed"] >= 1 and "myaccount.google.com" in out["devices_url"]
    assert app.state()["saved_email"] is None
    app.post("/api/session/resume", expect=404)


def test_not_remembered_saves_nothing(app, tmp_path):
    app.post("/api/signin", {"email": "you@example.com", "oauth_token": "oauth2_4/good", "remember": False})
    assert not (tmp_path / "tokens").exists()
    assert app.state()["saved_email"] is None


# -- plan, download, decrypt --------------------------------------------------------------------


def signed_in(app):
    app.post("/api/signin", {"email": "you@example.com", "oauth_token": "oauth2_4/good", "remember": False})


def test_plan_sizes_categories_and_key_check(app, tmp_path):
    signed_in(app)
    dest = tmp_path / "out"
    p = app.post("/api/plan", {"destination": str(dest)})
    std, e2e = p["backups"]["333"], p["backups"]["111"]
    assert std["categories"]["photos"] == {"bytes": 1200 + 1500, "files": 2}
    assert std["categories"]["chats"]["files"] == 1 and std["key_status"] == "missing"
    assert e2e["names_hidden"] is True  # media names are encrypted until the key is given
    assert p["space"]["free_bytes"] > 0

    p = app.post("/api/plan", {"destination": str(dest), "keys": {"111": KEY_HEX}})
    assert p["backups"]["111"]["key_status"] == "ok"
    assert p["backups"]["111"]["names_hidden"] is False
    assert p["backups"]["111"]["categories"]["videos"]["files"] == 1

    p = app.post("/api/plan", {"destination": str(dest), "keys": {"111": OTHER_HEX}})
    assert p["backups"]["111"]["key_status"] == "wrong"
    p = app.post("/api/plan", {"destination": str(dest), "keys": {"111": "xyz"}})
    assert p["backups"]["111"]["key_status"] == "invalid"


def test_download_then_decrypt_both_kinds(app, tmp_path):
    signed_in(app)
    dest = tmp_path / "out"
    job = app.post(
        "/api/jobs",
        {"backups": ["111", "333"], "destination": str(dest), "decrypt": True, "keys": {"111": KEY_HEX}},
    )
    assert job["state"] == "running"
    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest)}, expect=409)  # one at a time

    job = app.wait_job()
    assert job["state"] == "done", job
    e2e, std = job["backups"]
    assert e2e["decrypt"]["state"] == "done" and e2e["decrypt"]["failed_count"] == 0
    assert e2e["counts"]["photos"] == 1 and e2e["counts"]["chats"] == 2
    assert std["decrypt"]["state"] == "standard" and std["counts"]["photos"] == 2
    decrypted = dest / "111_20260101-decrypted"
    assert (decrypted / "Databases/msgstore.db").read_bytes() == sqlite_bytes("msgstore")
    assert (decrypted / "Media/WhatsApp Images/IMG-20260101-WA0001.jpg").is_file()
    assert (dest / "333_20260101/Media/WhatsApp Images/IMG-1.jpg").read_bytes() == b"jpeg" * 300

    # The plan now sees the files as already downloaded
    p = app.post("/api/plan", {"destination": str(dest)})
    assert p["backups"]["333"]["present_files"] == 5 and not p["backups"]["333"]["unfinished"]

    # Verify and open
    v = app.post("/api/verify", {"backup": "333"})
    deadline = time.monotonic() + 10
    while v["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.05)
        v = app.state()["verify"]
    assert v["result"]["passed"] is True
    app.post("/api/open", {"backup": "111", "what": "photos"})
    assert app.opened[-1] == decrypted / "Media/WhatsApp Images"
    app.post("/api/open", {"backup": "333", "what": "../../etc"}, expect=400)
    app.post("/api/open", {"backup": "999", "what": "folder"}, expect=404)


def test_skipped_categories_and_download_only(app, tmp_path):
    signed_in(app)
    dest = tmp_path / "out"
    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest), "decrypt": False, "skipped": ["videos"]})
    job = app.wait_job()
    assert job["state"] == "done"
    item = job["backups"][0]
    assert item["total_files"] == 4 and item["decrypt"]["state"] == "skipped"
    assert not (dest / "333_20260101/Media/WhatsApp Video").exists()


def test_wrong_key_downloads_but_decrypts_nothing(app, tmp_path):
    signed_in(app)
    dest = tmp_path / "out"
    app.post("/api/jobs", {"backups": ["111"], "destination": str(dest), "keys": {"111": OTHER_HEX}})
    job = app.wait_job()
    d = job["backups"][0]["decrypt"]
    assert d["state"] == "wrong-key"
    assert not (dest / "111_20260101-decrypted").exists()
    assert (dest / "111_20260101/Databases/msgstore.db.crypt15").is_file()


def test_unfinished_download_is_detected_and_resumed(app, tmp_path, google):
    signed_in(app)
    dest = tmp_path / "out"
    folder = dest / "333_20260101/Media/WhatsApp Images"
    folder.mkdir(parents=True)
    (folder / "IMG-1.jpg").write_bytes(b"jpeg" * 300)
    p = app.post("/api/plan", {"destination": str(dest)})
    assert p["backups"]["333"]["unfinished"] is True and p["backups"]["333"]["present_files"] == 1

    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest), "decrypt": False})
    job = app.wait_job()
    assert job["backups"][0]["already"] == 1 and job["state"] == "done"


def test_expired_sign_in_pauses_and_retry_continues(app, tmp_path, google):
    signed_in(app)
    real_download = google.download
    calls = {"n": 0}

    def flaky(path):
        calls["n"] += 1
        if calls["n"] == 2:
            raise AuthError("Google rejected the access token.")
        return real_download(path)

    google.download = flaky
    dest = tmp_path / "out"
    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest), "decrypt": False})
    job = app.wait_job()
    assert job["state"] == "paused" and job["pause_reason"] == "auth"

    google.download = real_download
    app.post("/api/jobs/retry")
    job = app.wait_job()
    assert job["state"] == "done" and job["backups"][0]["failed_count"] == 0


def test_failed_files_are_listed_and_stop_works(app, tmp_path, google):
    signed_in(app)
    real_download = google.download
    google.download = lambda path: FakeResponse(404) if "IMG-2" in path else real_download(path)
    dest = tmp_path / "out"
    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest), "decrypt": False})
    job = app.wait_job()
    item = job["backups"][0]
    assert item["failed_count"] == 1 and "IMG-2.jpg" in item["failed"][0][0]
    assert "HTTP 404" in item["failed"][0][1]


def test_events_stream_sends_job_updates(app, tmp_path):
    signed_in(app)
    app.post("/api/jobs", {"backups": ["333"], "destination": str(tmp_path / "out"), "decrypt": False})
    conn = http.client.HTTPConnection("127.0.0.1", app.srv.port, timeout=10)
    conn.request("GET", "/api/events", headers={"Host": app.host, "Cookie": app.cookie})
    r = conn.getresponse()
    assert r.getheader("Content-Type") == "text/event-stream"
    line = r.fp.readline()
    assert line.startswith(b"data: ")
    data = json.loads(line[6:])
    assert data["job"]["kind"] == "transfer"
    conn.close()


def test_quit_stops_the_server(app):
    app.post("/api/quit")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            app.request("GET", "/api/state")
        except OSError:
            return
        time.sleep(0.05)
    raise AssertionError("server still running")


# -- plan helpers -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,category",
    [
        ("Databases/msgstore.db.crypt14", "chats"),
        ("Backups/wa.db.crypt15", "chats"),
        ("Media/WhatsApp Images/Sent/IMG-1.jpg", "photos"),
        ("Media/WhatsApp Video Notes/x.mp4", "videos"),
        ("Media/WhatsApp Voice Notes/202601/PTT.opus", "voice"),
        ("Media/WhatsApp Animated Gifs/a.mp4", "stickers"),
        ("Media/WhatsApp Profile Photos/a.jpg", "other"),
    ],
)
def test_categories(path, category):
    assert plan.category_of(path) == category


def test_exclude_patterns_match_the_downloader():
    import fnmatch

    patterns = plan.exclude_patterns(["videos"])
    assert any(fnmatch.fnmatch("Media/WhatsApp Video/Sent/VID-1.mp4", p) for p in patterns)
    assert not any(fnmatch.fnmatch("Media/WhatsApp Images/IMG.jpg", p) for p in patterns)


def test_settings_survive_bad_files(tmp_path):
    path = tmp_path / "ui.json"
    path.write_text("{not json")
    s = plan.Settings(path)
    assert s.get("destination") is None
    s.set(destination="D:/x")
    assert plan.Settings(path).get("destination") == "D:/x"


def test_sqlite_header_constant():
    assert SQLITE_HEADER.startswith(b"SQLite")


def test_verify_ignores_skipped_categories(app, tmp_path):
    signed_in(app)
    dest = tmp_path / "out"
    app.post("/api/jobs", {"backups": ["333"], "destination": str(dest), "decrypt": False, "skipped": ["videos"]})
    assert app.wait_job()["state"] == "done"
    v = app.post("/api/verify", {"backup": "333"})
    deadline = time.monotonic() + 10
    while v["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.05)
        v = app.state()["verify"]
    assert v["result"]["passed"] is True and v["result"]["missing_count"] == 0
