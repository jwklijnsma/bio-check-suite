"""Turn an upload, a folder or an archive into a list of text files.

Archives are read in memory with strict limits: nothing outside the root, no links, no device
files, a cap on the unpacked size and the number of files. Nothing is ever executed.
"""

from __future__ import annotations

import fnmatch
import io
import os
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

MAX_FILE = 1024 * 1024
MAX_FILES = 20000
ARCHIVES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".terraform", ".tox",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", ".idea", ".next"}
SKIP_FILES = ("*.min.js", "*.min.css", "*.map", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
              "composer.lock", "poetry.lock", "uv.lock", "go.sum", "Cargo.lock", "*.svg")


class IntakeError(ValueError):
    pass


class Intake:
    def __init__(self, max_mb: int = 50):
        self.limit = max_mb * 1024 * 1024
        self.max_mb = max_mb
        self.files: dict[str, str] = {}
        self.gaps: list[str] = []
        self.whole_tree = False     # a repo, folder or archive (not a few loose files)
        self._bytes = 0
        self._full = False

    def add_dir(self, root: str | Path) -> "Intake":
        root = Path(root)
        self.whole_tree = True
        for base, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                p = Path(base) / name
                if p.is_symlink() or not p.is_file():
                    continue
                rel = p.relative_to(root).as_posix()
                try:
                    if self._wanted(rel, p.stat().st_size):
                        self._add(rel, p.read_bytes())
                except OSError as exc:
                    self.gaps.append(f"{rel}: cannot read ({exc.strerror})")
        return self

    def add_path(self, path: str | Path) -> "Intake":
        p = Path(path).expanduser()
        if not p.exists():
            raise IntakeError(f"{p}: not found")
        return self.add_dir(p) if p.is_dir() else self.add_bytes(p.name, p.read_bytes())

    def add_bytes(self, name: str, data: bytes) -> "Intake":
        rel = safe_rel(name)
        if not rel:
            raise IntakeError(f"unsafe file name: {name[:80]!r}")
        if rel.lower().endswith(ARCHIVES):
            self._archive(rel, data)
        elif self._wanted(rel, len(data)):
            if "/" in rel:
                self.whole_tree = True
            self._add(rel, data)
        return self

    def result(self) -> dict[str, str]:
        if not self.files:
            raise IntakeError("nothing to scan: no readable text files found")
        return self.files

    # ------------------------------------------------------------------------------------
    def _archive(self, name: str, data: bytes) -> None:
        self.whole_tree = True
        try:
            if name.lower().endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    items = [(m.filename, m.file_size, m) for m in zf.infolist()
                             if not m.is_dir() and (m.external_attr >> 16) & 0o170000 != 0o120000]
                    self._members(items, lambda m: zf.open(m))
            else:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    items = []
                    for m in tf:
                        if m.isfile():
                            items.append((m.name, m.size, m))
                        if len(items) > MAX_FILES * 5:
                            raise IntakeError(f"{name}: too many files in the archive")
                    self._members(items, lambda m: tf.extractfile(m))
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError, NotImplementedError) as exc:
            raise IntakeError(f"{name}: not a readable archive ({exc})") from exc

    def _members(self, items, opener) -> None:
        clean = [(safe_rel(n), size, m) for n, size, m in items]
        bad = sum(1 for n, _, _ in clean if not n)
        if bad:
            self.gaps.append(f"{bad} file(s) with an unsafe path in the archive were skipped")
        clean = [c for c in clean if c[0]]
        tops = {n.split("/", 1)[0] for n, _, _ in clean}
        strip = len(tops) == 1 and all("/" in n for n, _, _ in clean)     # repo-main/...
        for n, size, m in clean:
            rel = n.split("/", 1)[1] if strip else n
            if self._wanted(rel, size):
                with opener(m) as fh:
                    self._add(rel, fh.read(MAX_FILE + 1))

    def _wanted(self, rel: str, size: int) -> bool:
        parts = rel.split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]) or any(fnmatch.fnmatch(parts[-1], s) for s in SKIP_FILES):
            return False
        if size > MAX_FILE:
            self.gaps.append(f"{rel}: skipped, larger than 1 MiB")
            return False
        return True

    def _add(self, rel: str, data: bytes) -> None:
        if len(data) > MAX_FILE or b"\0" in data[:8192]:
            return                  # lied about its size, or binary
        if len(self.files) >= MAX_FILES:
            if not self._full:
                self.gaps.append(f"stopped at {MAX_FILES} files; the rest was not scanned")
                self._full = True
            return
        self._bytes += len(data)
        if self._bytes > self.limit:
            raise IntakeError(f"more than {self.max_mb} MB of text; scan a smaller part")
        self.files[rel] = data.decode("utf-8", "replace").replace("\r\n", "\n")


def safe_rel(name: str) -> str | None:
    n = (name or "").replace("\\", "/")
    while n.startswith("./"):
        n = n[2:]
    p = PurePosixPath(n)
    if not n or p.is_absolute() or ".." in p.parts or (len(n) > 1 and n[1] == ":") or not n.isprintable():
        return None
    return p.as_posix()
