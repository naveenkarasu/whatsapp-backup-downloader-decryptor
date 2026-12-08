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

"""Desktop integration: open a folder, pick a folder, keep the computer awake. All best effort."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import threading
from typing import Optional

_PICK_FOLDER_SCRIPT = """
import sys, tkinter
from tkinter import filedialog
root = tkinter.Tk()
root.withdraw()
root.attributes("-topmost", True)
path = filedialog.askdirectory(initialdir=sys.argv[1] or None, title="Where should the backups go?", mustexist=False)
sys.stdout.write(path or "")
"""


def open_path(path: pathlib.Path) -> bool:
    """Show a folder in File Explorer / Finder / the file manager."""
    path = pathlib.Path(path)
    if not path.exists():
        return False
    try:
        if sys.platform == "win32":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
        return True
    except OSError:
        return False


def pick_folder(initial: Optional[str] = None, timeout: float = 600) -> Optional[str]:
    """Open the system folder picker. Returns None if cancelled or unavailable (e.g. no tkinter).

    Runs in a separate process: Tk must own the main thread on some systems, and a stuck dialog
    can't hang the server.
    """
    try:
        done = subprocess.run(
            [sys.executable, "-I", "-c", _PICK_FOLDER_SCRIPT, initial or ""],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    result = done.stdout.strip()
    return str(pathlib.Path(result)) if result else None


def folder_picker_available() -> bool:
    try:
        import tkinter  # noqa: F401
    except ImportError:
        return False
    return True


class KeepAwake:
    """Stop the computer sleeping while a long job runs (the screen may still turn off).

    start() and stop() can be called from any thread. On Windows the request belongs to a thread, so a
    small helper thread holds it until stop().
    """

    ES_CONTINUOUS = 0x80000000
    ES_SYSTEM_REQUIRED = 0x00000001

    def __init__(self):
        self.active = False
        self._lock = threading.Lock()
        self._process: Optional[subprocess.Popen] = None
        self._release: Optional[threading.Event] = None

    @staticmethod
    def supported() -> bool:
        return sys.platform in ("win32", "darwin") or bool(_which("systemd-inhibit"))

    def start(self) -> bool:
        with self._lock:
            if self.active:
                return True
            try:
                if sys.platform == "win32":
                    self._release = threading.Event()
                    ready = threading.Event()
                    result = {}
                    threading.Thread(
                        target=self._hold_windows, args=(self._release, ready, result), daemon=True
                    ).start()
                    ready.wait(5)
                    self.active = bool(result.get("ok"))
                elif sys.platform == "darwin":
                    self._process = subprocess.Popen(["caffeinate", "-i", "-w", str(os.getpid())])
                    self.active = True
                elif _which("systemd-inhibit"):
                    self._process = subprocess.Popen(
                        ["systemd-inhibit", "--what=sleep", "--why=Downloading WhatsApp backup", "sleep", "infinity"]
                    )
                    self.active = True
            except Exception:
                self.active = False
            return self.active

    def _hold_windows(self, release: threading.Event, ready: threading.Event, result: dict) -> None:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        result["ok"] = bool(kernel32.SetThreadExecutionState(self.ES_CONTINUOUS | self.ES_SYSTEM_REQUIRED))
        ready.set()
        release.wait()
        kernel32.SetThreadExecutionState(self.ES_CONTINUOUS)

    def stop(self) -> None:
        with self._lock:
            if not self.active:
                return
            try:
                if self._release is not None:
                    self._release.set()
                if self._process is not None:
                    self._process.terminate()
            except Exception:
                pass
            self._process = None
            self._release = None
            self.active = False


def _which(name: str) -> Optional[str]:
    from shutil import which

    return which(name)
