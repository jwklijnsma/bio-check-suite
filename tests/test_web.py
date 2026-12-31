import base64
import json
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer

import pytest
import requests

from biosuite import cluster, gitsource
from biosuite.cli import main
from biosuite.oidc import OIDC
from biosuite.web import App, _token, make_handler, serve

TOKEN = "test-token-0123456789"


class Client:
    def __init__(self, app):
        self.app = app
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.http = requests.Session()
        self.http.trust_env = False

    def __call__(self, method, path, body=None, token=TOKEN, **headers):
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.http.request(method, self.url + path, json=body, headers=headers, allow_redirects=False, timeout=10)

    def scan(self, body):
        r = self("POST", "/api/scans", body)
        assert r.status_code == 202, r.text
        for _ in range(200):
            s = self("GET", f"/api/scans/{r.json()['id']}").json()
            if s["status"] in ("done", "failed"):
                return s
            time.sleep(0.02)
        raise AssertionError("scan did not finish")


@pytest.fixture
def web(tmp_path, make_api):
    _, k8s = make_api()
    c = Client(App(tmp_path / "data", TOKEN, cluster_scan=lambda: cluster.scan(k8s), cluster_available=lambda: True))
    yield c
    c.srv.shutdown()


def up(**files):
    return {"type": "upload", "files": [{"name": n.replace("_py", ".py"), "data": base64.b64encode(t.encode()).decode()} for n, t in files.items()]}


def test_upload_plan_and_reports(web):
    s = web.scan(up(a_py="eval(x)"))
    assert s["status"] == "done" and s["counts"]["high"] == 1
    md = web("GET", f"/api/scans/{s['id']}/plan.md")
    assert "Remove eval()" in md.text and "attachment" in md.headers["Content-Disposition"]
    assert web("GET", f"/api/scans/{s['id']}/plan.sarif").json()["version"] == "2.1.0"
    assert web("POST", f"/api/scans/{s['id']}/steps", {"rule": "SRC021", "done": True}).json()["done"] == ["SRC021"]
    assert "- [x] Done" in web("GET", f"/api/scans/{s['id']}/plan.md").text
    assert web("POST", f"/api/scans/{s['id']}/steps", {"rule": "NOPE", "done": True}).status_code == 400


def test_compares_with_the_previous_scan(web):
    web.scan(up(a_py="eval(x)\nhashlib.md5(x)"))
    s = web.scan(up(a_py="eval(x)\npickle.loads(x)"))
    assert (s["plan"]["diff"]["new"], s["plan"]["diff"]["fixed"]) == (1, 1)


def test_cluster_and_host_report(web):
    s = web.scan({"type": "cluster"})
    assert s["kind"] == "cluster" and s["findings"] == 6
    s = web.scan({"type": "report", "report": {"hostname": "web01", "findings": [{"check_id": "RHL001", "severity": "HIGH", "message": "m", "location": "x"}]}})
    assert (s["kind"], s["name"], s["findings"]) == ("host", "web01", 1)


def test_survives_a_restart(web, tmp_path):
    s = web.scan(up(a_py="eval(x)"))
    again = App(tmp_path / "data", TOKEN)
    assert again.get(s["id"]).plan["findings"][0]["rule"] == "SRC021"
    assert web("DELETE", f"/api/scans/{s['id']}").status_code == 200
    assert web("GET", f"/api/scans/{s['id']}").status_code == 404


def test_code_is_not_kept(web, tmp_path):
    web.scan(up(a_py="eval(x)\n" + "\n" * 20 + "SOMETHING_FAR_AWAY = 1"))
    assert "SOMETHING_FAR_AWAY" not in "".join(f.read_text() for f in (tmp_path / "data/scans").glob("*.json"))


def test_login(web):
    for path in ("/api/scans", "/api/status", "/api/scans/0123456789abcdef/plan.md"):
        assert web("GET", path, token=None).status_code == 401
        assert web("GET", path, token="wrong-token-wrong-token").status_code == 401
    r = web("GET", f"/?token={TOKEN}", token=None)
    assert r.status_code == 302 and "HttpOnly" in r.headers["Set-Cookie"] and "SameSite=Strict" in r.headers["Set-Cookie"]
    assert web("GET", "/api/scans", token=None).status_code == 200                              # cookie
    assert web("POST", "/api/scans", {"type": "cluster"}, token=None).status_code == 403         # no CSRF header
    assert web("POST", "/api/scans", {"type": "cluster"}, token=None, **{"X-Bio": "1"}).status_code == 202
    assert web("GET", "/healthz", token=None).status_code == 200


def test_page_and_headers(web):
    r = web("GET", "/", token=None)
    assert "script-src 'self'" in r.headers["Content-Security-Policy"] and "unsafe" not in r.headers["Content-Security-Policy"]
    assert web("GET", "/../web.py", token=None).status_code == 404


@pytest.mark.parametrize("body", [{}, {"type": "x"}, {"type": "upload", "files": []}, {"type": "upload", "files": [{"name": "a", "data": "%"}]},
                                  {"type": "git", "url": "http://github.com/a/b"}, {"type": "git", "url": "https://10.0.0.1/a/b"},
                                  {"type": "git", "url": "https://github.com/a/b", "ref": "--upload-pack=x"}, {"type": "report", "report": 1}])
def test_bad_requests(web, body):
    assert web("POST", "/api/scans", body).status_code == 400


def test_sso_leaves_the_token_to_scripts(tmp_path):
    oidc = OIDC("https://idp.example.com", "bio", "s", "https://bio.example.com", cookie="bio_session")
    c = Client(App(tmp_path, TOKEN, oidc))
    assert c("GET", "/api/login", token=None).json() == {"sso": True, "in": False}
    assert c("GET", f"/?token={TOKEN}", token=None).status_code == 403
    assert c("GET", "/api/scans", token=None, Cookie=f"bio_token={TOKEN}").status_code == 401
    assert c("GET", "/api/scans").status_code == 200
    oidc._sessions["sid"] = {"user": "jan", "exp": time.time() + 60}
    assert c("GET", "/api/scans", token=None, Cookie="bio_session=sid").status_code == 200
    c.srv.shutdown()


def test_generated_token_is_private_and_kept(tmp_path, caplog):
    t = _token(tmp_path)
    assert _token(tmp_path) == t and (tmp_path / "web-token").stat().st_mode & 0o077 == 0 and t not in caplog.text
    with pytest.raises(SystemExit):
        serve("0.0.0.0", 0, str(tmp_path), no_token=True)


# -- git --------------------------------------------------------------------------------------
def test_git_urls(monkeypatch):
    assert gitsource.parse_url("https://github.com/a/b/tree/main/x") == ("https://github.com/a/b.git", "a/b")
    assert gitsource.parse_url("https://gitlab.com/g/s/p/-/tree/main") == ("https://gitlab.com/g/s/p.git", "g/s/p")
    for bad in ("ssh://github.com/a/b", "file:///etc", "https://user:pw@github.com/a/b", "https://github.com/../x", "https://github.com.evil.example/a/b", ""):
        with pytest.raises(gitsource.GitError):
            gitsource.parse_url(bad)
    monkeypatch.setenv("BIO_GIT_ALLOWED_HOSTS", "git.example.com")
    assert gitsource.parse_url("https://git.example.com:8443/a/b.git")[0] == "https://git.example.com:8443/a/b.git"
    with pytest.raises(gitsource.GitError):
        gitsource.parse_url("https://github.com/a/b")


def test_git_token_goes_to_its_own_host_only(monkeypatch, tmp_path):
    seen = []

    def run(cmd, env=None, **kw):
        seen.append((cmd, env))
        return subprocess.CompletedProcess(cmd, 0, "abc\n", "")
    monkeypatch.setattr(gitsource.subprocess, "run", run)
    monkeypatch.setenv("BIO_GIT_TOKEN", "sekret")
    monkeypatch.setenv("BIO_GIT_TOKEN_HOST", "gitlab.com")
    b64 = base64.b64encode(b"oauth2:sekret").decode()
    for host, sent in (("gitlab.com", True), ("github.com", False)):
        seen.clear()
        gitsource.clone(f"https://{host}/a/b", "", tmp_path / "x")
        cmd, env = seen[0]
        assert "sekret" not in " ".join(cmd) and b64 not in " ".join(cmd) and "BIO_GIT_TOKEN" not in env
        assert any(b64 in v for v in env.values()) is sent


# -- command line -------------------------------------------------------------------------------
def test_cli(tmp_path, capsys):
    (tmp_path / "a.py").write_text("hashlib.md5(x)\n")
    out = tmp_path / "plan.md"
    assert main(["scan", str(tmp_path / "a.py"), "-o", str(out)]) == 0          # medium is below --fail-on high
    assert main(["scan", str(tmp_path / "a.py"), "-o", str(out), "--fail-on", "medium"]) == 1
    assert "Replace MD5" in out.read_text()
    assert main(["scan", str(tmp_path / "nope")]) == 2
    assert main(["scan", str(tmp_path), "-o", "x.pdf"]) == 2
    r = tmp_path / "r.json"
    r.write_text(json.dumps({"hostname": "h", "findings": []}))
    assert main(["report", str(r), "-o", str(tmp_path / "h.json")]) == 0


def test_model_only_adds_suggestions():
    from biosuite import advise, codescan, plan

    class Llm:
        model = "test"

        def chat_json(self, system, user, schema):
            assert "hunter2" not in user
            return {"advice": ["do this", 5], "example": "x"}
    p = plan.build(codescan.scan({"a.py": 'password = "hunter2-hunter2"'}, "t"))
    before = json.dumps(p["findings"])
    advise.advise(p, llm=Llm())
    assert p["steps"][0]["ai"]["advice"] == ["do this", "5"] and json.dumps(p["findings"]) == before
    assert "Suggestion for this case" in plan.to_markdown(p)
