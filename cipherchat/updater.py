"""Safe version checker & 1-command GitHub self-updater for CipherChat.

Design:
- Checks `raw.githubusercontent.com` (no 60 req/hr unauthenticated GitHub API limit on shared NAT Wi-Fi).
- Never silently executes remote code; only notifies the user and runs `git pull --ff-only` on explicit request.
- Automatically re-installs `requirements.txt` only when its SHA-256 changes.
- Safe for user vaults & local configs (`vaults/`, `client_config.json`, `server_data/` are gitignored).
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import REPO_BRANCH, REPO_SLUG, __version__

VERSION_RE = re.compile(r'__version__\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+)["\']')
SAFE_REQ_LINE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*"
    r"(?:\[[A-Za-z0-9._,-]+\])?"
    r"(?:\s*(?:==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9.*+_!-]+"
    r"(?:\s*,\s*(?:==|>=|<=|~=|!=|>|<)\s*[A-Za-z0-9.*+_!-]+)*)?$"
)
RAW_INIT_URL = (
    f"https://raw.githubusercontent.com/{REPO_SLUG}/{REPO_BRANCH}/cipherchat/__init__.py"
)


def is_trusted_origin_url(remote_url: str, repo_slug: str = REPO_SLUG) -> bool:
    """Verify git origin URL points strictly to the official GitHub repository."""
    clean = remote_url.strip().rstrip("/")
    if clean.endswith(".git"):
        clean = clean[:-4]
    low = clean.lower()
    slug_low = repo_slug.lower()
    allowed = {
        f"https://github.com/{slug_low}",
        f"git@github.com:{slug_low}",
        f"ssh://git@github.com/{slug_low}",
    }
    return low in allowed


def validate_requirements_text(content: str) -> tuple[bool, str]:
    """Ensure requirements.txt contains only safe PyPI package specs (no flags/URLs/paths)."""
    for lineno, raw in enumerate(content.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if (
            line.startswith("-")
            or "://" in line
            or "@" in line
            or "/" in line
            or "\\" in line
            or ".." in line
            or not SAFE_REQ_LINE_RE.match(line)
        ):
            return False, f"Baris requirements.txt #{lineno} tidak lolos validasi keamanan: {line!r}"
    return True, "OK"


@dataclass
class UpdateCheckResult:
    local_version: str
    remote_version: str | None
    update_available: bool
    error: str | None = None


def parse_semver(ver: str) -> tuple[int, int, int]:
    """Parse 'X.Y.Z' into comparable integer tuple."""
    parts = ver.strip().lstrip("vV").split(".")
    nums = [int(p) for p in parts[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def extract_version_from_source(source_text: str) -> str | None:
    match = VERSION_RE.search(source_text)
    return match.group(1) if match else None


def check_for_updates_sync(
    *,
    timeout: float = 3.5,
    url: str = RAW_INIT_URL,
    local_version: str = __version__,
) -> UpdateCheckResult:
    """Fetch remote `__version__` from GitHub without blocking long or throwing."""
    try:
        low_url = url.strip().lower()
        if not (
            low_url.startswith("https://")
            or low_url.startswith("http://127.0.0.1")
            or low_url.startswith("http://localhost")
        ):
            return UpdateCheckResult(
                local_version=local_version,
                remote_version=None,
                update_available=False,
                error="URL update wajib menggunakan HTTPS.",
            )
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": f"CipherChat/{local_version}",
                "Cache-Control": "no-cache",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
        remote_ver = extract_version_from_source(body)
        if not remote_ver:
            return UpdateCheckResult(
                local_version=local_version,
                remote_version=None,
                update_available=False,
                error="Versi remote tidak ditemukan.",
            )
        is_newer = parse_semver(remote_ver) > parse_semver(local_version)
        return UpdateCheckResult(
            local_version=local_version,
            remote_version=remote_ver,
            update_available=is_newer,
        )
    except Exception as exc:
        return UpdateCheckResult(
            local_version=local_version,
            remote_version=None,
            update_available=False,
            error=str(exc),
        )


async def check_for_updates(
    *,
    timeout: float = 3.5,
    url: str = RAW_INIT_URL,
    local_version: str = __version__,
) -> UpdateCheckResult:
    """Non-blocking async wrapper around `check_for_updates_sync`."""
    return await asyncio.to_thread(
        check_for_updates_sync,
        timeout=timeout,
        url=url,
        local_version=local_version,
    )


def _sha256_file(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_self_update_sync(
    repo_dir: Path | None = None,
    *,
    allow_untrusted_origin: bool = False,
) -> tuple[bool, str]:
    """Pull latest changes safely via `git pull --ff-only` and sync validated pip requirements."""
    root = (repo_dir or Path(__file__).resolve().parents[1]).resolve()
    if not (root / ".git").exists():
        return (
            False,
            "Folder ini bukan repository Git. Clone ulang dari "
            f"https://github.com/{REPO_SLUG} agar fitur auto-update bekerja.",
        )

    req_file = root / "requirements.txt"
    req_hash_before = _sha256_file(req_file)
    old_ver = __version__

    try:
        # Security Fix #7: Verify git remote `origin` points strictly to official repository
        if not allow_untrusted_origin:
            remote_res = subprocess.run(
                ["git", "remote", "get-url", "origin"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=10,
            )
            if remote_res.returncode != 0:
                return False, f"Gagal membaca git remote origin: {remote_res.stderr.strip()}"
            origin_url = remote_res.stdout.strip()
            if not is_trusted_origin_url(origin_url):
                return (
                    False,
                    f"[SECURITY BLOCK] Remote origin tidak terpercaya ({origin_url}). "
                    f"Auto-update hanya diizinkan dari github.com/{REPO_SLUG}.",
                )

        # Ensure working tree tracked files are not dirty (untracked vaults/configs are ignored)
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
        )
        if status.returncode != 0:
            return False, f"Gagal cek git status: {status.stderr.strip()}"
        if status.stdout.strip():
            return (
                False,
                "Ada perubahan lokal pada file kode yang belum di-commit. "
                "Simpan/revert dulu (`git checkout -- .`) sebelum auto-update.",
            )

        pull = subprocess.run(
            ["git", "pull", "--ff-only", "origin", REPO_BRANCH],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if pull.returncode != 0:
            detail = (pull.stderr or pull.stdout).strip()
            return False, f"Gagal git pull: {detail}"

        pull_out = (pull.stdout or "").strip()

        # Re-read updated version from disk
        init_file = root / "cipherchat" / "__init__.py"
        new_ver = (
            extract_version_from_source(init_file.read_text(encoding="utf-8"))
            if init_file.exists()
            else old_ver
        ) or old_ver

        # Sync dependencies only if requirements.txt actually changed AND passes strict validation
        deps_updated = False
        if _sha256_file(req_file) != req_hash_before and req_file.exists():
            req_ok, req_err = validate_requirements_text(req_file.read_text(encoding="utf-8"))
            if not req_ok:
                return (
                    False,
                    f"[SECURITY BLOCK] Kode ditarik ke v{new_ver}, tapi pip install dibatalkan: {req_err}",
                )
            pip_res = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--quiet", "-r", str(req_file)],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=120,
            )
            if pip_res.returncode != 0:
                return (
                    False,
                    f"Kode sudah di-update ke v{new_ver}, tapi pip install gagal: {pip_res.stderr.strip()}",
                )
            deps_updated = True

        # Keep shell launchers executable on POSIX
        if os.name != "nt":
            for sh in ("chat.sh", "server.sh"):
                p = root / sh
                if p.exists():
                    try:
                        p.chmod(p.stat().st_mode | 0o111)
                    except OSError:
                        pass

        if "Already up to date." in pull_out and new_ver == old_ver:
            return True, f"CipherChat sudah di versi terbaru (v{new_ver})."

        dep_note = " + dependency diperbarui" if deps_updated else ""
        return (
            True,
            f"Update berhasil! v{old_ver} -> v{new_ver}{dep_note}. "
            "Jalankan ulang CipherChat untuk memakai versi baru.",
        )
    except FileNotFoundError:
        return False, "Perintah `git` tidak ditemukan di PATH."
    except subprocess.TimeoutExpired:
        return False, "Timeout saat menghubungi GitHub. Cek koneksi internet."
    except Exception as exc:
        return False, f"Gagal update: {exc}"


async def run_self_update(repo_dir: Path | None = None) -> tuple[bool, str]:
    """Async wrapper for `run_self_update_sync`."""
    return await asyncio.to_thread(run_self_update_sync, repo_dir)
