"""
Fast GitHub repository fetch for VulnAI.

Downloads the public archive ZIP (no local git required).
Optimized: few URL attempts, short timeouts, early success.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import zipfile
from typing import Iterable, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


_GITHUB_HOSTS = {"github.com", "www.github.com"}


def normalize_github_url(raw: str) -> Tuple[str, str, str]:
    if not raw or not str(raw).strip():
        raise ValueError("GitHub repository URL is required.")

    text = str(raw).strip()

    ssh = re.match(r"^git@github\.com:([^/]+)/([^/\s]+?)(?:\.git)?/?$", text, re.I)
    if ssh:
        owner, repo = ssh.group(1), ssh.group(2)
        if repo.endswith(".git"):
            repo = repo[:-4]
        return f"https://github.com/{owner}/{repo}.git", owner, repo

    bare = re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$", text)
    if bare and "://" not in text and "github" not in text.lower():
        owner, repo = bare.group(1), bare.group(2)
        if repo.endswith(".git"):
            repo = repo[:-4]
        return f"https://github.com/{owner}/{repo}.git", owner, repo

    if text.startswith("//"):
        text = "https:" + text
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "https://" + text

    parsed = urlparse(text)
    host = (parsed.netloc or "").lower()
    if host not in _GITHUB_HOSTS:
        raise ValueError(
            f"Only public GitHub repositories are supported (got host '{host or 'unknown'}'). "
            "Example: https://github.com/owner/repo"
        )

    parts = [p for p in (parsed.path or "").split("/") if p]
    if len(parts) < 2:
        raise ValueError(
            "Could not parse owner/repository from URL. "
            "Use https://github.com/owner/repo"
        )

    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"https://github.com/{owner}/{repo}.git", owner, repo


def _archive_urls(owner: str, repo: str) -> List[str]:
    # Few fast endpoints only (avoid long sequential retries)
    return [
        f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/main",
        f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/master",
        f"https://codeload.github.com/{owner}/{repo}/zip/HEAD",
    ]


def _http_get(url: str, timeout: int = 25) -> bytes:
    req = Request(
        url,
        headers={
            "User-Agent": "VulnAI-Scanner/1.1",
            "Accept": "*/*",
        },
        method="GET",
    )
    with urlopen(req, timeout=timeout) as resp:
        # Stream with size guard (~40 MB max)
        chunks = []
        total = 0
        limit = 40 * 1024 * 1024
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise RuntimeError(
                    "Repository archive is larger than 40 MB. "
                    "Please scan a smaller repo, a subfolder ZIP, or individual files."
                )
            chunks.append(chunk)
        return b"".join(chunks)


def _download_archive(owner: str, repo: str, download_folder: str) -> str:
    last_err: Optional[Exception] = None
    data: Optional[bytes] = None

    for url in _archive_urls(owner, repo):
        try:
            print(f"[GitHub] Trying archive: {url}")
            data = _http_get(url, timeout=25)
            if data and len(data) > 100:
                print(f"[GitHub] Downloaded {len(data)} bytes from {url}")
                break
            data = None
        except HTTPError as e:
            last_err = e
            print(f"[GitHub] HTTP {e.code} for {url}")
            # 404 → try next branch; other errors still try next
            continue
        except URLError as e:
            last_err = e
            print(f"[GitHub] URL error for {url}: {e}")
            continue
        except Exception as e:
            last_err = e
            print(f"[GitHub] Error for {url}: {e}")
            continue

    if not data:
        raise RuntimeError(
            f"Could not download archive for {owner}/{repo}. "
            f"Repo must be public. Last error: {last_err}"
        )

    if os.path.exists(download_folder):
        shutil.rmtree(download_folder, ignore_errors=True)
    os.makedirs(download_folder, exist_ok=True)

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            zf.extractall(download_folder)
    except zipfile.BadZipFile as e:
        raise RuntimeError(
            f"Downloaded data for {owner}/{repo} is not a valid ZIP archive."
        ) from e

    entries = [e for e in os.listdir(download_folder) if not e.startswith(".")]
    if len(entries) == 1:
        inner = os.path.join(download_folder, entries[0])
        if os.path.isdir(inner):
            for name in os.listdir(inner):
                src = os.path.join(inner, name)
                dst = os.path.join(download_folder, name)
                if os.path.exists(dst):
                    if os.path.isdir(dst):
                        shutil.rmtree(dst, ignore_errors=True)
                    else:
                        os.remove(dst)
                shutil.move(src, dst)
            try:
                os.rmdir(inner)
            except OSError:
                pass

    return download_folder


def _git_clone(clone_url: str, download_folder: str) -> str:
    if os.path.exists(download_folder):
        shutil.rmtree(download_folder, ignore_errors=True)

    try:
        from git import Repo
    except ImportError as e:
        raise RuntimeError(
            "GitPython is not installed. Run: pip install GitPython"
        ) from e

    try:
        Repo.clone_from(
            clone_url,
            download_folder,
            depth=1,
            single_branch=True,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except Exception as e:
        raise RuntimeError(
            f"git clone failed for {clone_url}. Details: {e}"
        ) from e

    return download_folder


def clone_repository(repo_url: str, download_folder: str) -> str:
    clone_url, owner, repo = normalize_github_url(repo_url)
    print(f"[GitHub] Normalized: owner={owner} repo={repo}")

    errors: List[str] = []

    try:
        path = _download_archive(owner, repo, download_folder)
        count = sum(len(files) for _, _, files in os.walk(path))
        print(f"[GitHub] Archive OK — {count} file(s)")
        if count == 0:
            raise RuntimeError("Archive extracted but contained no files.")
        return path
    except Exception as e:
        errors.append(f"archive: {e}")
        print(f"[GitHub] Archive failed: {e}")

    try:
        path = _git_clone(clone_url, download_folder)
        print(f"[GitHub] git clone OK → {path}")
        return path
    except Exception as e:
        errors.append(f"git: {e}")
        print(f"[GitHub] git clone failed: {e}")

    raise RuntimeError(
        "Failed to fetch GitHub repository. "
        + " | ".join(errors)
        + " Use a public repo URL like https://github.com/owner/repo"
    )


def get_source_files(folder: str, supported_extensions: Iterable[str]) -> List[str]:
    files: List[str] = []
    exts = set()
    for e in supported_extensions:
        e = e.lower()
        if not e.startswith("."):
            e = "." + e
        exts.add(e)

    # Skip bulky / low-value source-like files
    skip_names = {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.lock",
        "cargo.lock",
        "poetry.lock",
        "go.sum",
    }

    skip_dir_names = {
        "__pycache__", ".git", ".svn", ".hg", ".idea", ".vscode",
        "node_modules", "venv", ".venv", "env", "dist", "build",
        "coverage", ".pytest_cache", ".next", ".nuxt", "target",
        "vendor", "bower_components", "Pods", "DerivedData",
        "site-packages", ".tox", ".mypy_cache", "dist-packages",
    }

    max_file_bytes = 200 * 1024  # skip files > 200 KB

    for root, dirs, filenames in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in skip_dir_names and not d.startswith(".")]

        for filename in filenames:
            if filename.startswith("."):
                continue
            lower = filename.lower()
            if lower in skip_names:
                continue
            ext = os.path.splitext(filename)[1].lower()
            if ext not in exts:
                continue
            full = os.path.join(root, filename)
            try:
                if os.path.getsize(full) > max_file_bytes:
                    continue
            except OSError:
                continue
            files.append(full)

    files.sort()
    print(f"[GitHub] Source files found: {len(files)}")
    return files
