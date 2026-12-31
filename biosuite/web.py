"""`bio-suite serve`: the web GUI and its API.

* Closed by default. Every API call needs the access token (BIO_WEB_TOKEN; without it one is
  made and kept in the data folder) or a single sign-on session (BIO_OIDC_*, see oidc.py).
  Browsers trade the token for an HttpOnly, SameSite=Strict cookie.
* Requests from a browser that change something need the header `X-Bio: 1`. Another website
  cannot send that without a CORS preflight, which is never allowed (CSRF).
* Scans run one at a time on a worker thread. Results are kept on disk; uploaded and cloned
  code is not, only the redacted lines around findings.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import tempfile
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests

from . import __version__, advise, cluster, codescan, gitsource, netacl, plan as planner
from .intake import Intake, IntakeError, safe_rel
from .model import Result
from .oidc import OIDC, OIDCError

log = logging.getLogger("bio-check-suite")
STATIC = Path(__file__).resolve().parent / "static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8"), "/favicon.svg": ("favicon.svg", "image/svg+xml")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
COOKIE, CSRF = "bio_token", "X-Bio"
JOB = re.compile(r"^/api/scans/([a-f0-9]{16})(?:/(plan\.md|plan\.json|plan\.sarif|steps))?$")
REPORTS = {"plan.md": "text/markdown; charset=utf-8", "plan.json": "application/json", "plan.sarif": "application/json"}
KEEP = 200
QUEUE_LIMIT = 20


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Scan:
    FIELDS = ("id", "kind", "name", "origin", "status", "message", "error", "created", "ended", "done")

    def __init__(self, kind: str, name: str, origin: str = ""):
        self.id = secrets.token_hex(8)
        self.kind, self.name, self.origin = kind, name, origin     # origin: what "the same target" means
        self.status, self.message, self.error = "queued", "waiting", ""
        self.created, self.ended = time.time(), 0.0
        self.done: list[str] = []           # rules ticked off in the GUI
        self.plan: dict | None = None
        self.work = None                    # callable that gives a Result, until it ran
        self.ai = False

    def summary(self) -> dict:
        p = self.plan or {}
        return {**{k: getattr(self, k) for k in self.FIELDS}, "counts": p.get("counts"), "steps": len(p.get("steps", [])),
                "findings": len(p.get("findings", [])), "gaps": len(p.get("gaps", [])), "diff": p.get("diff")}


class App:
    def __init__(self, data_dir: str | Path, token: str | None, oidc: OIDC | None = None, max_mb: int = 50,
                 cluster_scan=cluster.scan, cluster_available=cluster.available):
        self.dir = Path(data_dir) / "scans"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.token, self.oidc, self.max_mb = token, oidc, max_mb
        self.cluster_scan, self.cluster_available = cluster_scan, cluster_available
        self.scans: dict[str, Scan] = {}
        self.lock = threading.RLock()
        self.queue: queue.Queue[str] = queue.Queue()
        self._load()
        threading.Thread(target=self._worker, daemon=True).start()

    # -- storage -----------------------------------------------------------------------
    def _load(self) -> None:
        for f in self.dir.glob("*.json"):
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
                s = Scan(d["kind"], d["name"])
                for k in Scan.FIELDS:
                    setattr(s, k, d[k])
                s.plan = d.get("plan")
            except (OSError, ValueError, KeyError, TypeError):
                log.warning("cannot read %s, skipped", f.name)
                continue
            if s.status in ("queued", "running"):
                s.status, s.error = "failed", "the server restarted during this scan"
            self.scans[s.id] = s

    def _save(self, s: Scan) -> None:
        f = self.dir / f"{s.id}.json"
        tmp = f.with_suffix(".tmp")
        tmp.write_text(json.dumps({**{k: getattr(s, k) for k in Scan.FIELDS}, "plan": s.plan}, ensure_ascii=False), encoding="utf-8")
        tmp.replace(f)

    def get(self, sid: str) -> Scan:
        s = self.scans.get(sid)
        if not s:
            raise ApiError(404, "no such scan")
        return s

    def listing(self) -> list[dict]:
        with self.lock:
            return [s.summary() for s in sorted(self.scans.values(), key=lambda s: -s.created)]

    def delete(self, sid: str) -> None:
        with self.lock:
            if self.get(sid).status in ("queued", "running"):
                raise ApiError(409, "wait until the scan is finished")
            del self.scans[sid]
            (self.dir / f"{sid}.json").unlink(missing_ok=True)

    # -- scans -------------------------------------------------------------------------
    def submit(self, body: dict) -> Scan:
        kind = body.get("type")
        if kind == "git":
            url, ref = str(body.get("url") or ""), str(body.get("ref") or "").strip()
            clone_url, name = gitsource.parse_url(url)
            if ref and not gitsource.REF.match(ref):
                raise ApiError(400, "not a valid branch or tag name")
            s = Scan("code", name + (f" ({ref})" if ref else ""), f"git {clone_url} {ref}")
            s.work = lambda: self._git(clone_url, ref, s.name)
        elif kind == "upload":
            intake, names = Intake(self.max_mb), []
            for item in body.get("files") or []:
                if isinstance(item, dict):
                    name = str(item.get("name") or "")
                    try:
                        intake.add_bytes(name, base64.b64decode(str(item.get("data") or ""), validate=True))
                    except (binascii.Error, ValueError) as exc:
                        raise ApiError(400, str(exc) if isinstance(exc, IntakeError) else f"{name}: bad encoding") from exc
                    names.append(safe_rel(name) or name)
            files = intake.result()
            tops = sorted({n.split("/")[0] for n in names})
            label = tops[0] + (f" +{len(tops) - 1}" if len(tops) > 1 else "")
            s = Scan("code", label[:120], f"upload {label}")

            def work() -> Result:
                res = codescan.scan(files, s.name, intake.whole_tree)
                res.gaps = intake.gaps + res.gaps
                return res
            s.work = work
        elif kind == "cluster":
            if not self.cluster_available():
                raise ApiError(400, "the app does not run in a cluster and has no oc or kubectl")
            s = Scan("cluster", os.environ.get("BIO_CLUSTER_NAME") or "this cluster", "cluster")
            s.work = self.cluster_scan
        elif kind == "report":
            try:
                res = cluster.from_report(body.get("report"))
            except (ValueError, TypeError) as exc:
                raise ApiError(400, str(exc)) from exc
            s = Scan(res.kind, res.name, f"report {res.kind} {res.name}")
            s.work = lambda: res
        else:
            raise ApiError(400, "type must be git, upload, cluster or report")
        s.ai = bool(body.get("ai")) and advise.configured()
        with self.lock:
            if sum(x.status == "queued" for x in self.scans.values()) >= QUEUE_LIMIT:
                raise ApiError(429, "too many scans are waiting")
            self.scans[s.id] = s
            old = sorted((x for x in self.scans.values() if x.status in ("done", "failed")), key=lambda x: x.created)
            for x in old[:max(0, len(self.scans) - KEEP)]:
                self.delete(x.id)
            self._save(s)
        self.queue.put(s.id)
        return s

    def _git(self, url: str, ref: str, name: str) -> Result:
        with tempfile.TemporaryDirectory(prefix="bio-git-") as tmp:
            dest = Path(tmp) / "repo"
            commit = gitsource.clone(url, ref, dest)
            intake = Intake(self.max_mb).add_dir(dest)
            res = codescan.scan(intake.result(), name, True)
        res.gaps = intake.gaps + res.gaps
        res.stats["commit"] = commit
        return res

    def _worker(self) -> None:
        while True:
            s = self.scans.get(self.queue.get())
            if s and s.work:
                self._run(s)

    def _run(self, s: Scan) -> None:
        s.status, s.message = "running", "scanning"
        try:
            res = s.work()
            p = planner.build(res)
            self._compare(s, p)
            if s.ai and p["steps"]:
                def progress(n: int, total: int) -> None:
                    s.message = f"asking the model about step {n + 1} of {total}"
                advise.advise(p, progress)
            s.plan, s.status, s.message = p, "done", ""
        except (gitsource.GitError, IntakeError, cluster.ClusterError) as exc:
            s.status, s.error, s.message = "failed", str(exc), ""
        except Exception as exc:  # noqa: BLE001 - a scan must not end the worker
            log.exception("scan %s failed", s.id)
            s.status, s.error, s.message = "failed", f"unexpected error: {exc.__class__.__name__} (see the server log)", ""
        s.work, s.ended = None, time.time()
        with self.lock:
            self._save(s)

    def _compare(self, s: Scan, p: dict) -> None:
        """New and fixed findings since the previous scan of the same target."""
        before = [x for x in list(self.scans.values()) if x.origin == s.origin and x.plan and x.created < s.created]
        if not before:
            return
        old = {f["id"] for f in max(before, key=lambda x: x.created).plan["findings"]}
        now = {f["id"] for f in p["findings"]}
        p["diff"] = {"new": len(now - old), "fixed": len(old - now), "new_ids": sorted(now - old)}

    def tick(self, sid: str, rule: str, done: bool) -> Scan:
        with self.lock:
            s = self.get(sid)
            if not s.plan or rule not in {x["rule"] for x in s.plan["steps"]}:
                raise ApiError(400, "no such step")
            s.done = sorted((set(s.done) | {rule}) if done else (set(s.done) - {rule}))
            self._save(s)
            return s

    def schedule(self, hours: float) -> None:
        """Scan the cluster every so many hours; a restart does not start an extra scan."""
        def loop() -> None:
            while True:
                last = max((s.created for s in list(self.scans.values()) if s.origin == "cluster"), default=0)
                wait = last + hours * 3600 - time.time()
                if wait <= 0:
                    try:
                        self.submit({"type": "cluster"})
                    except ApiError as exc:
                        log.warning("scheduled scan not started: %s", exc)
                    wait = hours * 3600
                time.sleep(min(wait, 3600))
        threading.Thread(target=loop, daemon=True).start()

    def status(self) -> dict:
        return {"version": __version__, "cluster": self.cluster_available(), "cluster_name": os.environ.get("BIO_CLUSTER_NAME", ""),
                "schedule_hours": float(os.environ.get("BIO_CLUSTER_SCAN_HOURS", "0") or 0), "git_hosts": gitsource.allowed_hosts(),
                "model": os.environ.get("BIO_OLLAMA_MODEL", "") if advise.configured() else "", "max_mb": self.max_mb,
                "auth": self.token is not None or self.oidc is not None, "sso": self.oidc is not None}


def make_handler(app: App):
    max_body = int(app.max_mb * 1024 * 1024 * 1.4) + 65536

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "bio-check-suite", ""
        timeout = 120

        def log_message(self, fmt, *args):      # no access log: a login link has the token in it
            pass

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), "X-Content-Type-Options": "nosniff",
                         "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
                         "Content-Security-Policy": CSP, **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code: int, data, extra: dict | None = None):
            self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8", extra)

        def _redirect(self, where: str, cookie: str = ""):
            self._send(302, b"", "text/plain", {"Location": where, **({"Set-Cookie": cookie} if cookie else {})})

        # -- who is it -------------------------------------------------------------------
        def _cookie(self, name: str) -> str | None:
            jar = cookies.SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie", ""))
            except cookies.CookieError:
                return None
            return jar[name].value if name in jar else None

        def _token_ok(self, candidate: str | None) -> bool:
            if app.token is None or not candidate:
                return False
            return hmac.compare_digest(candidate.encode(), app.token.encode()) \
                and netacl.ip_allowed(netacl.client_ip(self.client_address[0], self.headers))

        def _authorized(self) -> bool:
            if app.token is None and app.oidc is None:
                return True                                     # --no-token, loopback only
            if app.oidc and app.oidc.user(self._cookie(app.oidc.cookie)):
                return True
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return self._token_ok(auth[7:].strip())
            # with single sign-on the token is for scripts only
            return app.oidc is None and self._token_ok(self._cookie(COOKIE))

        def _login(self, token: str) -> str:
            if app.oidc:
                raise ApiError(403, "log in with single sign-on; the token is for scripts")
            if not self._token_ok(token):
                time.sleep(0.5)
                raise ApiError(401, "wrong access token")
            https = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"
            return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{'; Secure' if https else ''}"

        def _sso(self, path: str, qs: dict):
            if app.oidc is None:
                raise ApiError(404, "single sign-on is not configured")
            try:
                if path == "/auth/login":
                    return self._redirect(app.oidc.login_url("/"))
                if path == "/auth/callback":
                    sid, nxt = app.oidc.callback({k: v[0] for k, v in qs.items()})
                    return self._redirect(nxt, app.oidc.cookie_header(sid))
                return self._redirect(app.oidc.logout(self._cookie(app.oidc.cookie)), app.oidc.cookie_header("", 0))
            except OIDCError as exc:
                raise ApiError(403, f"login failed: {exc}") from exc
            except (requests.RequestException, ValueError, KeyError) as exc:
                raise ApiError(502, "login failed: the identity provider did not answer") from exc

        # -- requests ----------------------------------------------------------------------
        def _body(self, limit: int) -> dict:
            if "application/json" not in self.headers.get("Content-Type", ""):
                raise ApiError(415, "send JSON")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError as exc:
                raise ApiError(411, "Content-Length missing") from exc
            if not 0 <= length <= limit:
                self.close_connection = True
                raise ApiError(413, f"more than {app.max_mb} MB" if limit > 65536 else "request too large")
            try:
                data = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError) as exc:
                raise ApiError(400, "bad JSON") from exc
            if not isinstance(data, dict):
                raise ApiError(400, "expected a JSON object")
            return data

        def do_GET(self):
            self._route("GET")

        do_HEAD = do_GET

        def do_POST(self):
            self._route("POST")

        def do_DELETE(self):
            self._route("DELETE")

        def _route(self, method: str):
            url = urlparse(self.path)
            path, qs = url.path, parse_qs(url.query)
            try:
                if method == "GET":
                    if path == "/healthz":
                        return self._json(200, {"ok": True})
                    if path in ("/auth/login", "/auth/callback", "/auth/logout"):
                        return self._sso(path, qs)
                    if path == "/" and "token" in qs:
                        return self._redirect("/", self._login(qs["token"][0]))
                    if path in FILES:
                        name, ctype = FILES[path]
                        return self._send(200, (STATIC / name).read_bytes(), ctype)
                if not path.startswith("/api/"):
                    raise ApiError(404, "not found")
                if method != "GET" and self.headers.get(CSRF) != "1" and not self.headers.get("Authorization", "").startswith("Bearer "):
                    raise ApiError(403, f"missing header {CSRF}: 1")
                if path == "/api/login":
                    if method == "GET":
                        return self._json(200, {"sso": app.oidc is not None, "in": self._authorized()})
                    return self._json(200, {"ok": True}, {"Set-Cookie": self._login(str(self._body(4096).get("token") or "").strip())})
                if not self._authorized():
                    raise ApiError(401, "log in first")
                self._api(method, path)
            except ApiError as exc:
                self._json(exc.status, {"error": str(exc)})
            except (IntakeError, gitsource.GitError) as exc:
                self._json(400, {"error": str(exc)})
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True

        def _api(self, method: str, path: str):
            if method == "GET" and path == "/api/status":
                return self._json(200, app.status())
            if path == "/api/scans":
                if method == "GET":
                    return self._json(200, {"scans": app.listing()})
                if method == "POST":
                    return self._json(202, app.submit(self._body(max_body)).summary())
            m = JOB.match(path)
            if not m:
                raise ApiError(404, "not found")
            sid, what = m.groups()
            if method == "DELETE" and not what:
                app.delete(sid)
                return self._json(200, {"ok": True})
            if method == "POST" and what == "steps":
                b = self._body(4096)
                return self._json(200, app.tick(sid, str(b.get("rule") or ""), b.get("done") is True).summary())
            if method != "GET" or what == "steps":
                raise ApiError(405, "method not allowed")
            s = app.get(sid)
            if not what:
                return self._json(200, {**s.summary(), "plan": s.plan})
            if not s.plan:
                raise ApiError(409, "there is no plan (yet)")
            text = {"plan.md": lambda: planner.to_markdown(s.plan, set(s.done)), "plan.json": lambda: planner.to_json(s.plan),
                    "plan.sarif": lambda: planner.to_sarif(s.plan)}[what]()
            self._send(200, text.encode(), REPORTS[what], {"Content-Disposition": f'attachment; filename="{what}"'})

    return Handler


def _token(data: Path) -> str:
    """The configured token, or one that is made once and kept in the data folder."""
    token = os.environ.get("BIO_WEB_TOKEN", "").strip()
    if token:
        if len(token) < 16:
            raise SystemExit("BIO_WEB_TOKEN must have at least 16 characters")
        return token
    f = data / "web-token"
    if not f.is_file() or not f.read_text().strip():
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(32) + "\n")
    # say where it is, not what it is: container logs are often collected centrally
    log.info("access token: see %s", f)
    return f.read_text().strip()


def serve(bind: str, port: int, data_dir: str, no_token: bool = False) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    data = Path(data_dir).expanduser()
    data.mkdir(parents=True, exist_ok=True)
    try:
        oidc = OIDC.from_env("BIO", "bio_session")
    except OIDCError as exc:
        raise SystemExit(str(exc)) from exc
    if no_token and not (bind == "localhost" or ipaddress.ip_address(bind).is_loopback):
        raise SystemExit("--no-token only works on a loopback address")
    app = App(data, None if no_token else _token(data), oidc, int(os.environ.get("BIO_MAX_UPLOAD_MB", "50")))
    hours = float(os.environ.get("BIO_CLUSTER_SCAN_HOURS", "0") or 0)
    if hours > 0 and app.cluster_available():
        app.schedule(max(hours, 1))
    httpd = ThreadingHTTPServer((bind, port), make_handler(app))
    httpd.daemon_threads = True
    log.info("bio-check-suite %s on http://%s:%s", __version__, bind, port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
