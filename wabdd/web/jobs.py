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

"""Background jobs for the web UI: download (then decrypt) a queue of backups, or verify a folder.

A job runs in its own thread and keeps a JSON-friendly snapshot that the server streams to the page.
"""

from __future__ import annotations

import collections
import copy
import itertools
import json
import pathlib
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..backups import BackupInfo
from ..decryptor import DecryptEvents, Decryptor, WrongKeyError, scan_folder
from ..downloader import (
    DOWNLOADED,
    FAILED,
    METADATA_FILE,
    SKIPPED_EXISTING,
    Downloader,
    DownloadEvents,
    RemoteFile,
    write_manifest,
)
from ..verify import load_manifest, verify_folder
from .plan import CATEGORY_ORDER, category_of, real_name
from .system import KeepAwake

MAX_LISTED_FAILURES = 200
_ids = itertools.count(1)


def decrypted_folder(folder: pathlib.Path) -> pathlib.Path:
    return pathlib.Path(f"{folder}-decrypted")


class Job:
    kind = "job"

    def __init__(self):
        self.id = next(_ids)
        self.lock = threading.Lock()
        self.cancel_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.state = "running"  # running, paused, stopped, done, failed
        self.message: Optional[str] = None
        self.version = 0  # bumped on every change, so the stream only sends news

    def start(self) -> None:
        self.thread = threading.Thread(target=self._main, name=f"wabdd-{self.kind}-{self.id}", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.cancel_event.set()

    @property
    def finished(self) -> bool:
        return self.state != "running"

    def touch(self) -> None:
        self.version += 1

    def _main(self) -> None:
        try:
            self.run()
        except Exception as e:  # Report anything unexpected to the page instead of dying silently
            with self.lock:
                self.state = "failed"
                self.message = f"{type(e).__name__}: {e}"
                self.touch()

    def run(self) -> None:
        raise NotImplementedError

    def snapshot(self) -> Dict[str, Any]:
        raise NotImplementedError


class _BackupProgress:
    def __init__(self, backup: BackupInfo, folder: pathlib.Path, decrypt: str):
        self.backup = backup
        self.folder = folder
        self.state = "waiting"
        self.total_files = 0
        self.total_bytes = 0
        self.done_files = 0
        self.done_bytes = 0
        self.already = 0
        self.failed: List[List[str]] = []
        self.failed_count = 0
        self.counts: Dict[str, int] = {}
        self.decrypt = {"state": decrypt, "total": 0, "done": 0, "failed": [], "failed_count": 0, "checked": None}

    def to_json(self) -> Dict[str, Any]:
        b = self.backup
        return {
            "id": b.id,
            "phone": b.phone_number,
            "encryption": b.encryption,
            "folder": str(self.folder),
            "decrypted_folder": str(decrypted_folder(self.folder)) if self.decrypt["state"] == "done" else None,
            "state": self.state,
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "done_files": self.done_files,
            "done_bytes": self.done_bytes,
            "already": self.already,
            "failed": self.failed,
            "failed_count": self.failed_count,
            "counts": self.counts,
            "decrypt": dict(self.decrypt),
        }


class TransferJob(Job, DownloadEvents):
    """Download each backup in turn; then decrypt the end-to-end encrypted ones if asked to."""

    kind = "transfer"

    def __init__(
        self,
        client,
        backups: Sequence[BackupInfo],
        list_files: Callable[[BackupInfo], List[RemoteFile]],
        destination: pathlib.Path,
        decrypt: bool,
        skipped_categories: Sequence[str] = (),
        keys: Optional[Dict[str, Any]] = None,
        keep_awake: bool = True,
        threads: int = 8,
        retries: int = 3,
        retry_delay: float = 2.0,
    ):
        Job.__init__(self)
        self.client = client
        self.list_files = list_files
        self.destination = pathlib.Path(destination)
        self.decrypt = decrypt
        self.skipped = set(skipped_categories)
        self.keys = keys or {}
        self.keep_awake_wanted = keep_awake
        self.keep_awake = KeepAwake()
        self.threads = threads
        self.retries = retries
        self.retry_delay = retry_delay
        self.params = {
            "backups": [b.id for b in backups],
            "destination": str(self.destination),
            "decrypt": decrypt,
            "skipped": sorted(self.skipped),
        }

        self.items: List[_BackupProgress] = []
        for b in backups:
            if not decrypt:
                dstate = "skipped"
            elif b.encryption == "none":
                dstate = "standard"
            elif b.encryption == "e2e-key" or (b.encryption == "e2e" and b.id in self.keys):
                dstate = "waiting"
            else:
                dstate = "unsupported"
            self.items.append(_BackupProgress(b, self.destination / b.folder_name, dstate))
        self.current = 0
        self.phase = "download"
        self.pause_reason: Optional[str] = None
        self.in_flight: Dict[str, List[Any]] = {}  # remote path -> [display name, size, received]
        self.retrying: set = set()  # files waiting to be retried after an error
        self.samples: collections.deque = collections.deque(maxlen=64)
        self.network_bytes = 0

    # -- download events (called from worker threads) ----------------------------------------------

    def on_file_start(self, file: RemoteFile) -> None:
        with self.lock:
            self.in_flight[file.remote_path] = [file.relative_path.split("/")[-1], file.size, 0]
            self.touch()

    def on_file_progress(self, file: RemoteFile, nbytes: int) -> None:
        with self.lock:
            entry = self.in_flight.get(file.remote_path)
            if entry:
                entry[2] += nbytes
            self.items[self.current].done_bytes += nbytes
            self.network_bytes += nbytes
            self.touch()

    def on_file_retry(self, file: RemoteFile, attempt: int, error: str) -> None:
        with self.lock:
            entry = self.in_flight.get(file.remote_path)
            if entry:
                self.items[self.current].done_bytes -= entry[2]
                entry[2] = 0
            self.retrying.add(file.remote_path)
            self.touch()

    def on_file_done(self, file: RemoteFile, status: str, error: Optional[str] = None) -> None:
        with self.lock:
            item = self.items[self.current]
            entry = self.in_flight.pop(file.remote_path, None)
            received = entry[2] if entry else 0
            self.retrying.discard(file.remote_path)
            item.done_files += 1
            if status == SKIPPED_EXISTING:
                item.done_bytes += file.size
                item.already += 1
            elif status == DOWNLOADED:
                item.done_bytes += file.size - received  # count the whole file, whatever was reported
            elif status == FAILED:
                item.done_bytes += file.size - received
                item.failed_count += 1
                if len(item.failed) < MAX_LISTED_FAILURES:
                    item.failed.append([file.relative_path, error or "unknown error"])
            else:  # cancelled / not started
                item.done_files -= 1
                item.done_bytes -= received
            self.touch()

    # -- the job -----------------------------------------------------------------------------------

    def _included(self, item: _BackupProgress, files: List[RemoteFile]) -> List[RemoteFile]:
        key = self.keys.get(item.backup.id)
        chosen = []
        counts = {c: 0 for c in CATEGORY_ORDER}
        for f in files:
            name = real_name(f, key)
            category = category_of(name) if name is not None else "other"
            if name is not None and category in self.skipped:
                continue
            chosen.append(f)
            counts[category] += 1
        item.counts = counts
        return chosen

    def run(self) -> None:
        if self.keep_awake_wanted:
            self.keep_awake.start()
        try:
            for index, item in enumerate(self.items):
                with self.lock:
                    self.current = index
                    self.phase = "download"
                    self.touch()
                if not self._download(item):
                    return
            for index, item in enumerate(self.items):
                if item.decrypt["state"] != "waiting":
                    continue
                with self.lock:
                    self.current = index
                    self.phase = "decrypt"
                    self.touch()
                self._decrypt(item)
                if self.cancel_event.is_set():
                    self._finish("stopped")
                    return
            self._finish("done")
        finally:
            self.keep_awake.stop()

    def _finish(self, state: str, reason: Optional[str] = None, message: Optional[str] = None) -> None:
        with self.lock:
            self.state = state
            self.pause_reason = reason
            self.message = message
            self.phase = "done" if state == "done" else self.phase
            self.in_flight.clear()
            self.touch()

    def _download(self, item: _BackupProgress) -> bool:
        backup = item.backup
        with self.lock:
            item.state = "listing"
            self.touch()
        try:
            files = self.list_files(backup)
        except Exception as e:
            kind = "auth" if type(e).__name__ == "AuthError" else None
            item.state = "failed"
            self._finish("paused" if kind else "failed", kind, str(e))
            return False

        item.folder.mkdir(parents=True, exist_ok=True)
        with open(item.folder / METADATA_FILE, "w") as f:
            json.dump(backup.metadata, f, separators=(",", ":"))
        included = self._included(item, files)
        write_manifest(item.folder, backup, included)  # what was chosen, so Verify doesn't miss skipped files
        with self.lock:
            item.state = "downloading"
            item.total_files = len(included)
            item.total_bytes = sum(f.size for f in included)
            self.touch()

        downloader = Downloader(
            self.client,
            item.folder,
            threads=self.threads,
            retries=self.retries,
            events=self,
            cancel_event=self.cancel_event,
            retry_delay=self.retry_delay,
        )
        result = downloader.run(included)

        if result.fatal_error:
            item.state = "paused"
            self._finish("paused", result.fatal_kind or "error", result.fatal_error)
            return False
        if result.cancelled:
            item.state = "stopped"
            self._finish("stopped")
            return False
        with self.lock:
            item.state = "downloaded" if item.decrypt["state"] == "waiting" else "done"
            self.touch()
        return True

    def _decrypt(self, item: _BackupProgress) -> None:
        key = self.keys.get(item.backup.id)
        if key is None:
            with self.lock:
                item.decrypt["state"] = "unsupported"
                self.touch()
            return
        scan = scan_folder(item.folder)
        job = self

        class Events(DecryptEvents):
            def on_file_done(self, file: pathlib.Path, ok: bool, error: Optional[str] = None) -> None:
                with job.lock:
                    item.decrypt["done"] += 1
                    if not ok:
                        item.decrypt["failed_count"] += 1
                        if len(item.decrypt["failed"]) < MAX_LISTED_FAILURES:
                            item.decrypt["failed"].append([str(file.relative_to(item.folder)), error or ""])
                    job.touch()

        decryptor = Decryptor(
            key, item.folder, decrypted_folder(item.folder), threads=2, events=Events(), cancel_event=self.cancel_event
        )
        with self.lock:
            item.state = "decrypting"
            item.decrypt.update(state="checking", total=len(scan.encrypted))
            self.touch()
        try:
            checked = decryptor.check_key(scan.encrypted)
        except WrongKeyError as e:
            with self.lock:
                item.state = "done"
                item.decrypt.update(state="wrong-key", error=str(e))
                self.touch()
            return
        with self.lock:
            item.decrypt.update(state="running", checked=checked.name if checked else None)
            self.touch()
        decryptor.run(scan.encrypted)
        with self.lock:
            item.state = "done"
            item.decrypt["state"] = "stopped" if self.cancel_event.is_set() else "done"
            self.touch()

    # -- snapshot ----------------------------------------------------------------------------------

    def _speed(self, now: float) -> float:
        self.samples.append((now, self.network_bytes))
        while len(self.samples) > 2 and now - self.samples[0][0] > 8:
            self.samples.popleft()
        if len(self.samples) < 2:
            return 0.0
        (t0, b0), (t1, b1) = self.samples[0], self.samples[-1]
        return (b1 - b0) / (t1 - t0) if t1 > t0 else 0.0

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            now = time.monotonic()
            speed = self._speed(now) if self.state == "running" and self.phase == "download" else 0.0
            items = [i.to_json() for i in self.items]
            remaining = sum(max(0, i["total_bytes"] - i["done_bytes"]) for i in items[self.current :])
            in_flight = sorted(self.in_flight.values(), key=lambda e: -e[1])[:3]
            return copy.deepcopy(
                {
                    "id": self.id,
                    "kind": self.kind,
                    "version": self.version,
                    "state": self.state,
                    "phase": self.phase,
                    "pause_reason": self.pause_reason,
                    "message": self.message,
                    "current": self.current,
                    "backups": items,
                    "params": self.params,
                    "speed_bps": round(speed),
                    "eta_seconds": round(remaining / speed) if speed > 1 else None,
                    "in_flight": [{"name": n, "size": s, "received": r} for n, s, r in in_flight],
                    "retrying": len(self.retrying),
                    "keep_awake": self.keep_awake.active,
                }
            )


class VerifyJob(Job):
    """Re-read every file of a downloaded backup and compare it with the checksums Google listed."""

    kind = "verify"

    def __init__(self, folder: pathlib.Path):
        super().__init__()
        self.folder = pathlib.Path(folder)
        self.done = 0
        self.total = 0
        self.result: Optional[Dict[str, Any]] = None

    def run(self) -> None:
        manifest = load_manifest(self.folder)
        if manifest is None:
            with self.lock:
                self.state = "failed"
                self.message = "This folder has no manifest.json, so there is nothing to compare with."
                self.touch()
            return
        _, files = manifest
        with self.lock:
            self.total = len(files)
            self.touch()

        def progress(done: int, total: int) -> None:
            with self.lock:
                self.done = done
                self.touch()
            if self.cancel_event.is_set():
                raise _Cancelled()

        try:
            result = verify_folder(self.folder, files, progress)
        except _Cancelled:
            with self.lock:
                self.state = "stopped"
                self.touch()
            return
        with self.lock:
            self.result = {
                "ok": result.ok,
                "missing": result.missing[:MAX_LISTED_FAILURES],
                "missing_count": len(result.missing),
                "mismatched": result.mismatched[:MAX_LISTED_FAILURES],
                "mismatched_count": len(result.mismatched),
                "passed": result.passed,
            }
            self.state = "done"
            self.touch()

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "id": self.id,
                "kind": self.kind,
                "version": self.version,
                "state": self.state,
                "message": self.message,
                "folder": str(self.folder),
                "done": self.done,
                "total": self.total,
                "result": copy.deepcopy(self.result),
            }


class _Cancelled(Exception):
    pass
