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

"""What a download will contain: media categories and their sizes, what is already on disk, free space,
and the UI's small settings file."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ..downloader import RemoteFile
from ..paths import UnsafePathError, safe_join

# Category -> folder names inside Media/. Chats (Databases/, Backups/) are always downloaded.
CATEGORIES: Dict[str, Sequence[str]] = {
    "photos": ("WhatsApp Images",),
    "videos": ("WhatsApp Video", "WhatsApp Video Notes"),
    "voice": ("WhatsApp Voice Notes",),
    "docs": ("WhatsApp Documents",),
    "audio": ("WhatsApp Audio",),
    "stickers": ("WhatsApp Stickers", "WhatsApp Animated Gifs"),
}
CHATS = "chats"
OTHER = "other"
CATEGORY_ORDER = [CHATS, *CATEGORIES, OTHER]


def category_of(path: str) -> str:
    """The category of a file, from its real (decrypted) relative path."""
    parts = path.replace("\\", "/").split("/")
    if parts and parts[0] in ("Databases", "Backups"):
        return CHATS
    for category, folders in CATEGORIES.items():
        if any(folder in parts for folder in folders):
            return category
    return OTHER


def exclude_patterns(skipped: Iterable[str]) -> List[str]:
    """`Downloader` exclude patterns (fnmatch, where * also matches /) for the skipped categories."""
    patterns = []
    for category in skipped:
        for folder in CATEGORIES.get(category, ()):
            patterns.append(f"*{folder}/*")
    return patterns


def real_name(file: RemoteFile, key) -> Optional[str]:
    """A file's real path. End-to-end encrypted media hide it in metadata readable only with the key."""
    if not file.relative_path.endswith(".mcrypt1"):
        return file.relative_path
    if key is None or not file.metadata:
        return None
    try:
        from wa_crypt_tools.lib.utils import mcrypt1_metadata_decrypt

        return str(mcrypt1_metadata_decrypt(key=key, encoded=file.metadata).get("name"))
    except Exception:
        return None


@dataclass
class BackupPlan:
    total_bytes: int = 0
    total_files: int = 0
    categories: Dict[str, Dict[str, int]] = field(default_factory=dict)  # name -> {bytes, files}
    names_hidden: bool = False  # e2e backup listed without the key: categories unknown
    present_bytes: int = 0  # already in the destination folder with the right size
    present_files: int = 0
    folder_exists: bool = False

    def to_json(self) -> Dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "total_files": self.total_files,
            "categories": self.categories,
            "names_hidden": self.names_hidden,
            "present_bytes": self.present_bytes,
            "present_files": self.present_files,
            "folder_exists": self.folder_exists,
            "unfinished": self.folder_exists and 0 < self.present_files < self.total_files,
        }


def plan_backup(files: Sequence[RemoteFile], key, folder: Optional[pathlib.Path]) -> BackupPlan:
    plan = BackupPlan(total_bytes=sum(f.size for f in files), total_files=len(files))
    plan.categories = {c: {"bytes": 0, "files": 0} for c in CATEGORY_ORDER}
    for f in files:
        name = real_name(f, key)
        if name is None:
            plan.names_hidden = True
            category = OTHER
        else:
            category = category_of(name)
        plan.categories[category]["bytes"] += f.size
        plan.categories[category]["files"] += 1

    if folder is not None and folder.is_dir():
        plan.folder_exists = True
        for f in files:
            try:
                target = safe_join(folder, f.relative_path)
            except UnsafePathError:
                continue
            try:
                if target.stat().st_size == f.size:
                    plan.present_bytes += f.size
                    plan.present_files += 1
            except OSError:
                pass
    return plan


def free_space(path: pathlib.Path) -> Optional[Dict[str, Any]]:
    """Free bytes on the drive holding ``path`` (or its nearest existing parent)."""
    probe = pathlib.Path(path).expanduser()
    for candidate in (probe, *probe.parents):
        if candidate.exists():
            try:
                usage = shutil.disk_usage(str(candidate))
            except OSError:
                return None
            drive = candidate.anchor or str(candidate)
            return {"free_bytes": usage.free, "drive": drive.rstrip("\\/") or drive}
    return None


# -- settings ------------------------------------------------------------------------------------


def config_dir() -> pathlib.Path:
    if sys.platform == "win32":
        base = pathlib.Path(os.environ.get("APPDATA") or pathlib.Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = pathlib.Path.home() / "Library" / "Application Support"
    else:
        base = pathlib.Path(os.environ.get("XDG_CONFIG_HOME") or pathlib.Path.home() / ".config")
    return base / "wabdd"


def default_destination() -> pathlib.Path:
    documents = pathlib.Path.home() / "Documents"
    return (documents if documents.is_dir() else pathlib.Path.home()) / "WhatsApp backups"


class Settings:
    """Non-secret UI preferences: last account email and download folder."""

    def __init__(self, path: Optional[pathlib.Path] = None):
        self.path = path or config_dir() / "ui.json"
        self.data: Dict[str, Any] = {}
        try:
            with open(self.path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                self.data = loaded
        except (OSError, ValueError):
            pass

    def get(self, name: str, default=None):
        return self.data.get(name, default)

    def set(self, **values) -> None:
        for k, v in values.items():
            if v is None:
                self.data.pop(k, None)
            else:
                self.data[k] = v
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
        except OSError:
            pass
