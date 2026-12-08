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

"""The web UI's HTTP server (standard library only).

Security model: the server listens on 127.0.0.1 only. The browser is opened with a one-time launch link
holding a random token, which is swapped for an HttpOnly, SameSite=Strict session cookie. Every request
must carry that cookie and a Host header naming this server (stops DNS rebinding). Requests that change
anything must also be POSTs with JSON, a matching Origin and an X-Wabdd header (stops cross-site
requests). Responses forbid framing, inline scripts and every outside connection.
"""

from __future__ import annotations

import hmac
import http.cookies
import json
import mimetypes
import pathlib
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional

from .. import __version__, credentials
from ..auth import SignInError, sign_in
from ..backups import BackupInfo, load_backups
from ..decryptor import KeyFormatError, parse_key
from ..downloader import RemoteFile, list_remote_files
from ..paths import UnsafePathError, safe_join
from ..wabackup import ApiError, AuthError, WaBackup
from . import plan, system
from .jobs import TransferJob, VerifyJob, decrypted_folder

STATIC_DIR = pathlib.Path(__file__).parent / "static"
SOURCE_URL = "https://github.com/naveenkarasu/whatsapp-backup-downloader-decryptor"
COOKIE_NAME = "wabdd_session"
MAX_BODY = 1024 * 1024
OPEN_TARGETS = {
    "folder": None,
    "photos": "Media/WhatsApp Images",
    "videos": "Media/WhatsApp Video",
    "docs": "Media/WhatsApp Documents",
    "voice": "Media/WhatsApp Voice Notes",
    "audio": "Media/WhatsApp Audio",
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class ApiProblem(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "error"):
        super().__init__(message)
        self.status = status
        self.code = code


class Session:
    """Everything the UI has done so far: sign-in, backups, the running job."""

    def __init__(
        self,
        settings: Optional[plan.Settings] = None,
        tokens_dir: Optional[pathlib.Path] = None,
        client_factory: Callable[..., Any] = WaBackup,
        sign_in_fn: Callable[..., credentials.Credentials] = sign_in,
        job_options: Optional[Dict[str, Any]] = None,
    ):
        self.settings = settings or plan.Settings()
        self.tokens_dir = tokens_dir or plan.config_dir() / "tokens"
        self.client_factory = client_factory
        self.sign_in_fn = sign_in_fn
        self.job_options = job_options or {}
        self.lock = threading.RLock()
        self.client = None
        self.email: Optional[str] = None
        self.backups: List[BackupInfo] = []
        self.files: Dict[str, List[RemoteFile]] = {}
        self.job: Optional[TransferJob] = None
        self.job_keys: Dict[str, Any] = {}
        self.verify_job: Optional[VerifyJob] = None
        self.stopping = threading.Event()

    # -- sign-in -----------------------------------------------------------------------------------

    def saved_email(self) -> Optional[str]:
        email = self.settings.get("last_account")
        if email and credentials.load(email, self.tokens_dir):
            return email
        return None

    def _use(self, creds: credentials.Credentials) -> Dict[str, Any]:
        client = self.client_factory(creds.auth_token, creds.master_token, creds.android_id)
        backups = self._fetch(client)
        with self.lock:
            self.client = client
            self.email = creds.email
            self.backups = backups
            self.files = {}
        return self.backups_json()

    def _fetch(self, client) -> List[BackupInfo]:
        try:
            return load_backups(client.get_backups())
        except AuthError as e:
            raise ApiProblem(str(e), 401, "auth") from e
        except ApiError as e:
            raise ApiProblem(str(e), 502, "google") from e
        except OSError as e:
            raise ApiProblem(f"Couldn't reach Google: {e}", 502, "network") from e

    def resume(self) -> Dict[str, Any]:
        email = self.settings.get("last_account")
        creds = credentials.load(email, self.tokens_dir) if email else None
        if creds is None:
            raise ApiProblem("No saved sign-in", 404, "no-saved")
        return self._use(creds)

    def sign_in(self, email: str, oauth_token: str, remember: bool) -> Dict[str, Any]:
        email = (email or "").strip()
        if "@" not in email:
            raise ApiProblem("Enter the Google account email address.", 400, "email")
        try:
            creds = self.sign_in_fn(email, oauth_token or "")
        except SignInError as e:
            raise ApiProblem(str(e), 401, "signin") from e
        except OSError as e:
            raise ApiProblem(f"Couldn't reach Google: {e}", 502, "network") from e
        result = self._use(creds)
        if remember:
            store = credentials.STORE_KEYRING if credentials.keyring_available() else credentials.STORE_FILE
            creds.auth_token = None  # short-lived; the master token is what lets us sign in again
            credentials.save(creds, store, self.tokens_dir)
            self.settings.set(last_account=email)
        return result

    def sign_out(self) -> Dict[str, Any]:
        with self.lock:
            email = self.email or self.settings.get("last_account")
            removed = credentials.delete(email, self.tokens_dir) if email else []
            self.settings.set(last_account=None)
            self.client = None
            self.email = None
            self.backups = []
            self.files = {}
        return {"removed": len(removed), "devices_url": credentials.GOOGLE_DEVICES_URL}

    def require_client(self):
        if self.client is None:
            raise ApiProblem("Sign in first.", 401, "signed-out")
        return self.client

    # -- backups -----------------------------------------------------------------------------------

    def backups_json(self) -> Dict[str, Any]:
        return {"email": self.email, "backups": [b.summary() for b in self.backups]}

    def refresh(self) -> Dict[str, Any]:
        backups = self._fetch(self.require_client())
        with self.lock:
            self.backups = backups
            self.files = {}
        return self.backups_json()

    def backup(self, backup_id: str) -> BackupInfo:
        for b in self.backups:
            if b.id == backup_id:
                return b
        raise ApiProblem(f"Unknown backup {backup_id}", 404, "unknown-backup")

    def cached_files(self, backup: BackupInfo) -> List[RemoteFile]:
        with self.lock:
            files = self.files.get(backup.id)
        if files is None:
            files = self.list_files(backup)
        return files

    def list_files(self, backup: BackupInfo) -> List[RemoteFile]:
        files = list_remote_files(self.require_client(), backup)
        with self.lock:
            self.files[backup.id] = files
        return files

    def plan(self, destination: str, keys: Dict[str, str]) -> Dict[str, Any]:
        self.require_client()
        dest = pathlib.Path(destination).expanduser() if destination else plan.default_destination()
        out = {"destination": str(dest), "space": plan.free_space(dest), "backups": {}}
        for b in self.backups:
            key, key_status = self._key_for(b, keys.get(b.id))
            try:
                files = self.cached_files(b)
            except AuthError as e:
                raise ApiProblem(str(e), 401, "auth") from e
            except ApiError as e:
                raise ApiProblem(str(e), 502, "google") from e
            if key is not None and key_status == "valid":
                key_status = _check_key_on_metadata(files, key)
            entry = plan.plan_backup(files, key if key_status == "ok" else None, dest / b.folder_name).to_json()
            entry["key_status"] = key_status
            out["backups"][b.id] = entry
        return out

    @staticmethod
    def _key_for(backup: BackupInfo, text: Optional[str]):
        if not text:
            return None, "missing"
        try:
            return parse_key(text), "valid"
        except KeyFormatError:
            return None, "invalid"

    # -- jobs --------------------------------------------------------------------------------------

    def start_job(self, body: Dict[str, Any]) -> Dict[str, Any]:
        client = self.require_client()
        with self.lock:
            if self.job is not None and not self.job.finished:
                raise ApiProblem("A download is already running.", 409, "busy")
            ids = body.get("backups") or []
            if not isinstance(ids, list) or not ids:
                raise ApiProblem("Choose at least one backup.", 400, "no-backups")
            chosen = [self.backup(str(i)) for i in ids]
            destination = str(body.get("destination") or "").strip()
            if not destination:
                raise ApiProblem("Choose where to save the backups.", 400, "destination")
            decrypt = bool(body.get("decrypt", True))
            keys = {}
            for b in chosen:
                text = (body.get("keys") or {}).get(b.id)
                if text:
                    try:
                        keys[b.id] = parse_key(text)
                    except KeyFormatError as e:
                        raise ApiProblem(f"The key for {b.phone_number}: {e}", 400, "key") from e
            if body.get("reuse_keys"):
                keys = {**self.job_keys, **keys}
            skipped = [c for c in body.get("skipped") or [] if c in plan.CATEGORIES]
            self.job = TransferJob(
                client,
                chosen,
                self.list_files,
                pathlib.Path(destination).expanduser(),
                decrypt=decrypt,
                skipped_categories=skipped,
                keys=keys,
                keep_awake=bool(body.get("keep_awake", True)),
                **self.job_options,
            )
            self.job_keys = keys
            self.settings.set(destination=destination)
            self.job.start()
            return self.job.snapshot()

    def retry_job(self) -> Dict[str, Any]:
        with self.lock:
            if self.job is None:
                raise ApiProblem("Nothing to retry.", 400, "no-job")
            params = dict(self.job.params)
        params["reuse_keys"] = True
        params["keep_awake"] = self.job.keep_awake_wanted
        return self.start_job(params)

    def set_keep_awake(self, on: bool) -> Dict[str, Any]:
        with self.lock:
            job = self.job
        if job is None or job.finished:
            return {"keep_awake": False}
        job.keep_awake_wanted = on
        if on:
            job.keep_awake.start()
        else:
            job.keep_awake.stop()
        job.touch()
        return {"keep_awake": job.keep_awake.active}

    def stop_job(self) -> Dict[str, Any]:
        with self.lock:
            if self.job is not None:
                self.job.stop()
            if self.verify_job is not None:
                self.verify_job.stop()
        return {"ok": True}

    def job_folder(self, backup_id: str) -> pathlib.Path:
        with self.lock:
            if self.job is not None:
                for item in self.job.items:
                    if item.backup.id == backup_id:
                        return item.folder
        raise ApiProblem("That backup hasn't been downloaded in this session.", 404, "no-folder")

    def verify(self, backup_id: str) -> Dict[str, Any]:
        folder = self.job_folder(backup_id)
        with self.lock:
            if self.verify_job is not None and not self.verify_job.finished:
                raise ApiProblem("Files are already being checked.", 409, "busy")
            self.verify_job = VerifyJob(folder)
            self.verify_job.start()
            return self.verify_job.snapshot()

    def open(self, backup_id: str, what: str) -> Dict[str, Any]:
        if what not in OPEN_TARGETS:
            raise ApiProblem("Unknown folder", 400, "open")
        folder = self.job_folder(backup_id)
        decrypted = decrypted_folder(folder)
        base = decrypted if decrypted.is_dir() else folder
        target = base
        if OPEN_TARGETS[what]:
            try:
                candidate = safe_join(base, OPEN_TARGETS[what])
            except UnsafePathError:
                candidate = base
            if candidate.is_dir():
                target = candidate
        return {"opened": system.open_path(target), "path": str(target)}

    def state(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "version": __version__,
                "source_url": SOURCE_URL,
                "devices_url": credentials.GOOGLE_DEVICES_URL,
                "signed_in": self.client is not None,
                "email": self.email,
                "saved_email": self.saved_email(),
                "keyring": credentials.keyring_available(),
                "folder_picker": system.folder_picker_available(),
                "keep_awake": system.KeepAwake.supported(),
                "destination": self.settings.get("destination") or str(plan.default_destination()),
                "job": self.job.snapshot() if self.job else None,
                "verify": self.verify_job.snapshot() if self.verify_job else None,
                "backups": [b.summary() for b in self.backups],
            }


def _check_key_on_metadata(files: List[RemoteFile], key) -> str:
    """'ok' if the key opens a media file's metadata, 'wrong' if it doesn't, 'valid' if nothing to test."""
    for f in files:
        if f.relative_path.endswith(".mcrypt1") and f.metadata:
            return "ok" if plan.real_name(f, key) is not None else "wrong"
    return "valid"


# -- HTTP ------------------------------------------------------------------------------------------


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, session: Session, port: int = 0):
        self.session = session
        self.launch_token = secrets.token_urlsafe(32)
        self.session_cookie = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self.allowed_origins = {f"http://{h}" for h in self.allowed_hosts}

    @property
    def launch_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?t={self.launch_token}"

    def stop_soon(self) -> None:
        self.session.stopping.set()
        self.session.stop_job()
        threading.Thread(target=self.shutdown, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "wabdd"
    sys_version = ""

    def log_message(self, format, *args):  # Never log: launch links carry the token
        pass

    # -- plumbing ----------------------------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str, headers: Optional[Dict[str, str]] = None):
        self.send_response(status)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data: Any):
        self._send(status, json.dumps(data).encode(), "application/json; charset=utf-8")

    def _text(self, status: int, message: str):
        page = f"<!doctype html><meta charset=utf-8><title>wabdd</title><p>{message}</p>"
        self._send(status, page.encode(), "text/html; charset=utf-8")

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def _cookie_ok(self) -> bool:
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return False
        morsel = cookie.get(COOKIE_NAME)
        return morsel is not None and hmac.compare_digest(morsel.value, self.server.session_cookie)

    def _read_body(self) -> bytes:
        """Read the request body (refused when too large). Read before replying, even to refuse:
        replying to an unread body makes Windows reset the connection."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiProblem("Bad request", 400)
        if length > MAX_BODY or length < 0:
            raise ApiProblem("Request too large", 413)
        return self.rfile.read(length) if length else b""

    @staticmethod
    def _parse(raw: bytes) -> Dict[str, Any]:
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise ApiProblem("Bad JSON", 400)
        if not isinstance(data, dict):
            raise ApiProblem("Bad JSON", 400)
        return data

    # -- GET ---------------------------------------------------------------------------------------

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._text(421, "Wrong host.")
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)

        if url.path == "/" and "t" in query:
            if hmac.compare_digest(query["t"][0], self.server.launch_token):
                cookie = f"{COOKIE_NAME}={self.server.session_cookie}; HttpOnly; SameSite=Strict; Path=/"
                return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})
            return self._text(403, "This link is out of date. Use the link printed when you started wabdd ui.")

        if not self._cookie_ok():
            return self._text(
                403,
                "Open wabdd with the link printed in the window where you ran <b>wabdd ui</b> "
                "(it opens automatically when you start it).",
            )

        if url.path in ("/", "/index.html"):
            return self._static("index.html")
        if url.path.startswith("/static/"):
            return self._static(url.path[len("/static/") :])
        if url.path == "/api/state":
            return self._json(200, self.server.session.state())
        if url.path == "/api/events":
            return self._events()
        return self._text(404, "Not found.")

    def _static(self, name: str):
        try:
            path = safe_join(STATIC_DIR, urllib.parse.unquote(name))
        except UnsafePathError:
            return self._text(404, "Not found.")
        if not path.is_file():
            return self._text(404, "Not found.")
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type.endswith("javascript"):
            content_type += "; charset=utf-8"
        self._send(200, path.read_bytes(), content_type)

    def _events(self):
        """Server-sent events: the job snapshots, whenever they change (at most 4 times a second)."""
        self.send_response(200)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        session = self.server.session
        last = (None, None)
        last_beat = time.monotonic()
        try:
            while not session.stopping.is_set():
                job, verify = session.job, session.verify_job
                marker = (
                    (job.id, job.version) if job else None,
                    (verify.id, verify.version) if verify else None,
                )
                if marker != last:
                    last = marker
                    data = {
                        "job": job.snapshot() if job else None,
                        "verify": verify.snapshot() if verify else None,
                    }
                    self.wfile.write(b"data: " + json.dumps(data).encode() + b"\n\n")
                    self.wfile.flush()
                    last_beat = time.monotonic()
                elif time.monotonic() - last_beat > 15:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    last_beat = time.monotonic()
                time.sleep(0.25)
            self.wfile.write(b"event: quit\ndata: {}\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    # -- POST --------------------------------------------------------------------------------------

    def do_POST(self):
        try:
            raw = self._read_body()
        except ApiProblem as e:
            self.close_connection = True
            return self._json(e.status, {"error": str(e), "code": e.code})
        if not self._host_ok():
            return self._text(421, "Wrong host.")
        if not self._cookie_ok():
            return self._json(403, {"error": "Not signed in to this wabdd window.", "code": "session"})
        if self.headers.get("Origin") not in self.server.allowed_origins or self.headers.get("X-Wabdd") != "1":
            return self._json(403, {"error": "Cross-site request refused.", "code": "origin"})
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._json(415, {"error": "JSON expected.", "code": "type"})

        session = self.server.session
        path = urllib.parse.urlsplit(self.path).path
        try:
            body = self._parse(raw)
            routes: Dict[str, Callable[[], Any]] = {
                "/api/session/resume": session.resume,
                "/api/signin": lambda: session.sign_in(
                    body.get("email", ""), body.get("oauth_token", ""), bool(body.get("remember", True))
                ),
                "/api/signout": session.sign_out,
                "/api/backups": session.refresh,
                "/api/plan": lambda: session.plan(str(body.get("destination") or ""), body.get("keys") or {}),
                "/api/space": lambda: {"space": plan.free_space(pathlib.Path(str(body.get("destination") or ".")))},
                "/api/pick-folder": lambda: {"path": system.pick_folder(str(body.get("initial") or ""))},
                "/api/jobs": lambda: session.start_job(body),
                "/api/jobs/retry": session.retry_job,
                "/api/jobs/stop": session.stop_job,
                "/api/jobs/keep-awake": lambda: session.set_keep_awake(bool(body.get("on"))),
                "/api/verify": lambda: session.verify(str(body.get("backup") or "")),
                "/api/open": lambda: session.open(str(body.get("backup") or ""), str(body.get("what") or "folder")),
                "/api/quit": self._quit,
            }
            handler = routes.get(path)
            if handler is None:
                raise ApiProblem("Not found", 404)
            return self._json(200, handler())
        except ApiProblem as e:
            return self._json(e.status, {"error": str(e), "code": e.code})
        except Exception as e:  # Never leak a traceback to the page, but say what went wrong
            return self._json(500, {"error": f"{type(e).__name__}: {e}", "code": "internal"})

    def _quit(self):
        self.server.stop_soon()
        return {"ok": True}


def make_server(port: int, session: Optional[Session] = None) -> Server:
    """Listen on ``port`` (or the next free one; 0 picks any)."""
    session = session or Session()
    if port == 0:
        return Server(session, 0)
    last_error: Optional[OSError] = None
    for candidate in range(port, port + 20):
        try:
            return Server(session, candidate)
        except OSError as e:
            last_error = e
    try:
        return Server(session, 0)
    except OSError:
        raise last_error  # type: ignore[misc]
