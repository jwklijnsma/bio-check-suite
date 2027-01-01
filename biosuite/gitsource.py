"""Shallow clone of an https git repository into a temporary folder.

* https only, and only from the hosts in BIO_GIT_ALLOWED_HOSTS (default github.com and
  gitlab.com; "*" allows any): the app sits inside the cluster network, so a free URL field
  would let a user probe internal services.
* The access token for private repositories (BIO_GIT_TOKEN, only sent to BIO_GIT_TOKEN_HOST)
  is handed to git through the environment. It is never part of the URL, the process
  arguments, the log or the report.
* Hooks, submodules, LFS and redirects are off.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,199}$")


class GitError(ValueError):
    pass


def allowed_hosts() -> list[str]:
    raw = os.environ.get("BIO_GIT_ALLOWED_HOSTS", "github.com,gitlab.com")
    return [h.strip().lower() for h in raw.split(",") if h.strip()]


def parse_url(url: str) -> tuple[str, str]:
    """(clone url, short name); raises GitError when the URL is not allowed."""
    u = urlsplit((url or "").strip())
    if u.scheme != "https" or not u.hostname:
        raise GitError("use an https:// repository URL")
    if u.username or u.password:
        raise GitError("no user name or token in the URL; set BIO_GIT_TOKEN on the server instead")
    try:
        port = f":{u.port}" if u.port else ""
    except ValueError as exc:
        raise GitError("bad port in the URL") from exc
    host = u.hostname.lower()
    hosts = allowed_hosts()
    if "*" not in hosts and host not in hosts:
        raise GitError(f"{host} is not in BIO_GIT_ALLOWED_HOSTS ({', '.join(hosts) or 'empty'})")
    path = u.path.strip("/")
    if not re.fullmatch(r"[\w.\-~/]+", path) or ".." in path.split("/"):
        raise GitError("that does not look like a repository URL")
    path = path.removesuffix(".git")
    if host == "github.com":
        path = "/".join(path.split("/")[:2])        # .../tree/main and such
    elif "/-/" in path:
        path = path.split("/-/")[0]                 # GitLab page links
    return f"https://{host}{port}/{path}.git", path


def clone(url: str, ref: str, dest: Path, timeout: int = 300) -> str:
    """Clone and return the short commit id."""
    clone_url, _ = parse_url(url)
    if ref and not REF.match(ref):
        raise GitError("not a valid branch or tag name")
    if not shutil.which("git"):
        raise GitError("git is not installed on the server")
    conf = {"http.followRedirects": "false", "core.hooksPath": "/dev/null", "core.symlinks": "false",
            "protocol.allow": "never", "protocol.https.allow": "always", "credential.helper": ""}
    token = os.environ.get("BIO_GIT_TOKEN", "").strip()
    token_host = os.environ.get("BIO_GIT_TOKEN_HOST", "").strip().lower()
    host = urlsplit(clone_url).hostname
    if token and token_host == host:
        basic = base64.b64encode(f"oauth2:{token}".encode()).decode()
        conf[f"http.https://{urlsplit(clone_url).netloc}/.extraHeader"] = f"Authorization: Basic {basic}"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BIO_", "GIT_"))}
    # keep a GIT_CONFIG_* the platform set (proxy, CA bundle), add ours after it
    n = int(os.environ.get("GIT_CONFIG_COUNT", "0") or 0)
    for i in range(n):
        for k in ("KEY", "VALUE"):
            env[f"GIT_CONFIG_{k}_{i}"] = os.environ.get(f"GIT_CONFIG_{k}_{i}", "")
    for k in ("GIT_SSL_CAINFO", "GIT_CONFIG_GLOBAL"):
        if k in os.environ:
            env[k] = os.environ[k]
    for i, (k, v) in enumerate(conf.items(), n):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = k, v
    env.update(GIT_CONFIG_COUNT=str(n + len(conf)), GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1",
               GIT_ASKPASS="true")
    cmd = ["git", "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags"]
    if ref:
        cmd += ["--branch", ref]
    try:
        p = subprocess.run([*cmd, "--", clone_url, str(dest)], env=env, capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"clone took longer than {timeout}s") from exc
    if p.returncode:
        last = (p.stderr.strip().splitlines() or ["git clone failed"])[-1][:300]
        raise GitError(f"cannot clone {clone_url}: {last}")
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short=10", "HEAD"], env=env,
                          capture_output=True, text=True, timeout=30, check=False)
    return head.stdout.strip()
