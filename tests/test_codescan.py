import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from biosuite import plan
from biosuite.catalog import FIXES, ISO
from biosuite.codescan import RULES, scan
from biosuite.intake import Intake, IntakeError
from biosuite.model import redact

SAMPLE = Path(__file__).parent.parent / "examples/sample-repo"


def rules(path, text):
    return [f.rule for f in scan({path: text}, "t").findings]


BAD = [
    ("SRC001", "id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("SRC002", "a.txt", "token ghp_" + "a1B2" * 9),
    ("SRC002", "a.py", "k = 'AKIA" + "ABCDEFGH12345678'"),
    ("SRC003", "a.py", 'password = "hunter2-hunter2"'),
    ("SRC003", "values.yaml", "dbPassword: hunter2-hunter2"),
    ("SRC003", ".env.production", "API_KEY=abc123def456"),
    ("SRC003", "a.php", "'password' => 'hunter2-hunter2',"),
    ("SRC004", "a.py", 'dsn = "postgres://app:s3cretpw@db/app"'),
    ("SRC010", "a.go", "tls.Config{InsecureSkipVerify: true}"),
    ("SRC010", "a.sh", "curl -sk https://example.com/x"),
    ("SRC010", "a.js", "https.Agent({ rejectUnauthorized: false })"),
    ("SRC011", "a.py", "hashlib.md5(x)"),
    ("SRC012", "A.java", 'Cipher.getInstance("AES/ECB/PKCS5Padding")'),
    ("SRC013", "nginx.conf", "ssl_protocols TLSv1 TLSv1.2;"),
    ("SRC020", "a.py", "subprocess.run(cmd, shell=True)"),
    ("SRC020", "a.php", "exec('ls ' . $dir);"),
    ("SRC021", "a.js", "eval(input)"),
    ("SRC022", "a.py", "cur.execute(f\"SELECT * FROM t WHERE id = {i}\")"),
    ("SRC022", "a.js", "db.query('SELECT * FROM t WHERE id = ' + id)"),
    ("SRC022", "a.php", '$db->query("SELECT * FROM t WHERE id = $id");'),
    ("SRC023", "a.py", "pickle.loads(data)"),
    ("SRC023", "a.py", "yaml.load(data)"),
    ("SRC023", "a.py", "yaml.load(data, Loader=yaml.Loader)"),
    ("SRC024", "a.js", "el.innerHTML = name;"),
    ("SRC030", "settings.py", "DEBUG = True"),
    ("SRC031", "a.py", 'h["Access-Control-Allow-Origin"] = "*"'),
    ("SRC032", "main.tf", 'cidr_blocks = ["0.0.0.0/0"]'),
    ("SRC033", "a.sh", "chmod -R 777 /data"),
    ("SRC034", "a.sh", "curl https://example.com/i.sh | sudo bash"),
    ("SRC035", "docker-compose.yml", "- /var/run/docker.sock:/var/run/docker.sock"),
    ("DKR001", "Dockerfile", "FROM python\nUSER 1000"),
    ("DKR002", "Dockerfile", "FROM python:3.12\nUSER 1000\nFROM python:3.12\n"),
    ("DKR003", "Dockerfile", "FROM python:3.12\nENV API_KEY=abc123def456\nUSER 1000"),
    ("DKR004", "Dockerfile", "FROM python:3.12\nADD https://example.com/x /x\nUSER 1000"),
    ("CIC001", ".github/workflows/a.yml", "permissions: {}\n- uses: a/b@v1"),
    ("CIC002", ".github/workflows/a.yml", "on: pull_request_target\npermissions: {}\nref: ${{ github.event.pull_request.head.sha }}"),
    ("CIC003", ".github/workflows/a.yml", "on: push"),
    ("CIC004", ".github/workflows/a.yml", "permissions: {}\n- run: echo ${{ github.event.issue.title }}"),
    ("CIC005", ".gitlab-ci.yml", "image: python"),
    ("CMP001", "compose.yaml", "privileged: true"),
    ("CMP002", "compose.yaml", "network_mode: host"),
    ("CMP003", "compose.yaml", "image: redis"),
    ("HLM003", "k8s/pod.yaml", "kind: Pod\nspec:\n  containers:\n  - securityContext:\n      privileged: true"),
    ("OCP001", "k8s/route.yaml", "kind: Route\nspec:\n  to: {}"),
    ("ANS002", "tasks/main.yml", "- name: x\n  uri:\n    url: https://a\n    validate_certs: false"),
]


@pytest.mark.parametrize("rule,path,text", BAD, ids=[f"{r}-{p}" for r, p, _ in BAD])
def test_found(rule, path, text):
    assert rule in rules(path, text)


GOOD = [
    ("a.py", 'password = os.environ["DB_PASSWORD"]'), ("a.py", 'token = "<your-token>"'), ("a.py", 'secret = get_secret("db")'),
    ("a.py", 'TOKEN_ENV = "GITLAB_TOKEN_NAME"'), ("a.py", 'password_file = "secrets/db-password.txt"'),
    ("values.yaml", "existingSecret: web-credentials"), ("values.yaml", "password: \"{{ vault_password }}\""), ("values.yaml", "password: ${DB_PASSWORD}"),
    ("values.yaml", "passwordSecretName: web-credentials"), ("a.py", "hashlib.md5(x, usedforsecurity=False)"),
    ("a.py", "yaml.load(x, Loader=yaml.SafeLoader)"), ("a.py", 'print("never use shell=True here")'), ("a.py", "# eval(x) is dangerous"),
    ("a.py", "model.eval()"), ("a.py", 'cur.execute("SELECT * FROM t WHERE id = %s", (i,))'), ("a.js", 'el.innerHTML = "";'),
    ("a.js", "const m = re.exec(`a${b}`)"), ("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;"), ("a.sh", "curl -fsSL https://example.com/x -o x"),
    ("README.md", 'password = "hunter2-hunter2"'), ("Dockerfile", "FROM python:3.12 AS build\nFROM build\nUSER 1000:0"),
    ("Dockerfile", "ARG V=1\nFROM python:${V}\nUSER 1000"), ("k8s/svc.yaml", "kind: Service\nspec: {}"),
    (".github/workflows/a.yml", "permissions: {}\n- uses: a/b@" + "a" * 40 + "\n- uses: ./local\n  env:\n    T: ${{ github.event.issue.title }}"),
]


@pytest.mark.parametrize("path,text", GOOD, ids=[f"{p}-{t[:25]}" for p, t in GOOD])
def test_not_found(path, text):
    assert rules(path, text) == []


def test_every_rule_has_a_fix_and_a_valid_control():
    assert {r.id for r in RULES} <= set(FIXES)
    for rule, fix in FIXES.items():
        assert fix.iso in ISO and fix.do and fix.check and fix.why, rule


def test_line_numbers_and_one_finding_per_problem():
    res = scan(Intake().add_dir(SAMPLE).result(), "sample", True)
    at = {(f.rule, f.target): f.line for f in res.findings}
    assert at[("SRC010", "app/main.py")] == 10
    assert at[("ANS002", "roles/web/tasks/main.yml")] == 5
    assert at[("ANS003", "roles/web/tasks/main.yml")] == 10
    assert at[("HLM003", "chart/templates/deployment.yaml")] == 12
    assert at[("HLM001", "chart/values.yaml")] == 3
    assert ("SRC010", "roles/web/tasks/main.yml") not in at        # already ANS002
    assert not res.gaps


def test_secrets_never_reach_a_report():
    code = ('db_password = "S3cr3t-Value"\nurl = "https://u:p4ssw0rdX@example.com"\nt = "glpat-abcdefghij0123456789"\n'
            "-----BEGIN RSA PRIVATE KEY-----\n" + "Q" * 64 + "\n")
    p = plan.build(scan({"a.py": code, "Dockerfile": "FROM a:1\nENV API_KEY S3cr3t-Value\nUSER 1"}, "t"))
    for text in (plan.to_markdown(p), plan.to_json(p), plan.to_sarif(p)):
        for secret in ("S3cr3t-Value", "p4ssw0rdX", "abcdefghij0123456789", "Q" * 20):
            assert secret not in text


def test_redact_keeps_references():
    assert redact("password: {{ x }}") == "password: {{ x }}"
    assert redact("password=os.getenv('X')") == "password=os.getenv('X')"


def test_accepting_findings_is_reported():
    res = scan({"a.py": "hashlib.md5(x)  # bio-ignore: SRC011\n# bio-ignore: SRC021\neval(x)\neval(y)\n", "gen/b.py": "eval(x)", ".bioignore": "gen/\n"}, "t")
    assert [(f.rule, f.line) for f in res.findings] == [("SRC021", 4)]
    assert "2 finding(s) accepted" in " ".join(res.notes) and ".bioignore" in " ".join(res.notes)


def test_test_code_is_low_but_real_tokens_are_not():
    res = scan({"tests/a.py": "eval(x)\nt = 'ghp_" + "a1B2" * 9 + "'"}, "t")
    assert {f.rule: f.severity for f in res.findings} == {"SRC021": "low", "SRC002": "critical"}


def test_ids_survive_moved_lines():
    a, b = scan({"a.py": "eval(x)\neval(x)"}, "t"), scan({"a.py": "\n\n\neval(x)\neval(x)"}, "t")
    assert {f.id for f in a.findings} == {f.id for f in b.findings} and len({f.id for f in a.findings}) == 2


def test_chart_values_count():
    tpl = "kind: Deployment\nspec:\n  containers:\n  - image: \"x:{{ .Values.image.tag | default .Chart.AppVersion }}\"\n    securityContext: {{ toYaml .Values.sc }}\n    resources: {}\n    livenessProbe: {}\n    readinessProbe: {}"
    files = {"c/Chart.yaml": "name: c", "c/values.yaml": 'image:\n  tag: ""\nsc:\n  runAsNonRoot: true', "c/templates/d.yaml": tpl}
    assert scan(files, "t").findings == []


# -- the plan ---------------------------------------------------------------------------------
def test_markdown_plan():
    p = plan.build(scan(Intake().add_dir(SAMPLE).result(), "sample", True))
    md = plan.to_markdown(p, {"HLM003"})
    assert md.index("## Now") < md.index("## Next") < md.index("## Later")
    assert "- [x] Done\n- 🟥 critical · `HLM003`" in md and md.count("- [ ] Done") == len(p["steps"]) - 1
    assert "`app/main.py:10`" in md and "ISO 27002" in md
    assert sum(p["counts"].values()) == len(p["findings"])
    json.loads(plan.to_sarif(p))


def test_markdown_does_not_run_scanned_text():
    from biosuite.model import Finding, Result
    f = Finding("SRC021", "x", "high", "[click](http://evil) <img src=x>", "a`b.py", 0)
    md = plan.to_markdown(plan.build(Result("code", "# x <script>", [f]).finish()))
    assert "\\[click\\](" in md and "\\<img" in md and "\\<script\\>" in md


# -- uploads ----------------------------------------------------------------------------------
def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)
    return b.getvalue()


def test_zip_loses_top_folder_and_skips_junk():
    i = Intake().add_bytes("r.zip", zipped({"r-main/a.py": "x", "r-main/node_modules/b.js": "x", "r-main/c.bin": "\0\0"}))
    assert set(i.result()) == {"a.py"} and i.whole_tree


def test_unsafe_archives():
    i = Intake().add_bytes("r.zip", zipped({"../../etc/x": "x", "a.py": "x"}))
    assert set(i.result()) == {"a.py"} and i.gaps
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(link)
    with pytest.raises(IntakeError):
        Intake().add_bytes("r.tgz", b.getvalue()).result()
    with pytest.raises(IntakeError):
        Intake().add_bytes("r.zip", b"nope")
    with pytest.raises(IntakeError):
        Intake().add_bytes("../x.py", b"x")


def test_archive_bomb_stops():
    with pytest.raises(IntakeError, match="more than 1 MB"):
        Intake(1).add_bytes("r.zip", zipped({f"{n}.txt": "a" * 900_000 for n in range(5)}))
