"""The code scanner: a repository in, findings with file and line out.

Two layers:
* the Ansible, Helm and OpenShift checks of bio_pipeline_check.py. The kind of each file is
  detected here, so nobody has to say which folder holds what;
* rules for everything else: secrets, cryptography, injection, configuration, Dockerfiles,
  Compose and CI pipelines.

Rules are regular expressions on single lines. That is fast and explainable, but it is not
data-flow analysis: see docs/limitations.md. `bio-ignore: SRC011` in a comment on the line, or
on the line above it, accepts one finding; a .bioignore file with
globs leaves out paths. The report says how much was left out.
"""

from __future__ import annotations

import fnmatch
import re
import tempfile
from pathlib import Path, PurePosixPath
from typing import Callable, NamedTuple

import bio_pipeline_check as pipeline

from .model import Finding, Result, from_script_finding, redact

SECRET, CRYPTO, HARD = "Cryptografie / Sleutelbeheer", "Cryptografie", "Hardening"
DEV, NET, CHANGE = "Veilige softwareontwikkeling", "Netwerkbeveiliging", "Wijzigingsbeheer"
ACCESS, PATCH, INCIDENT = "Toegangsbeveiliging", "Patchmanagement", "Incidentbeheer"

PY, JS, PHP = (".py",), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"), (".php",)
SHELL = (".sh", ".bash", ".zsh", ".ksh")
YAML = (".yml", ".yaml")
CONF = (".env", ".ini", ".conf", ".cfg", ".properties", ".toml")
PROSE = (".md", ".rst", ".txt", ".adoc", ".html", ".css", ".csv")

TEST_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|testdata|examples?|samples?)(/|$)"
                       r"|(^|/)(test_[^/]+|[^/]+[._](test|spec)\.\w+)$|\.(example|sample|dist)$", re.I)
IGNORE = re.compile(r"bio-ignore:\s*([A-Z0-9, ]+)")
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--|;|<!--)")
PLACEHOLDER = re.compile(
    r"^(x+|\*+|\.+|-+|<.*>|\[.*\]|%.*%|your[-_ ].*|.*(example|placeholder|dummy|replace|redacted|todo).*"
    r"|null|none|true|false|yes|no|string|str|password|secret|token|api[-_]?key|required|optional)$", re.I)


class Rule(NamedTuple):
    id: str
    severity: str
    category: str
    message: str
    pattern: re.Pattern
    ext: tuple[str, ...] | None = None          # None: every file except prose
    unless: re.Pattern | None = None            # the line is fine when this matches too
    check: Callable[[re.Match], bool] | None = None


def _outside_string(m: re.Match) -> bool:
    before = m.string[:m.start()]
    return before.count('"') % 2 == 0 and before.count("'") % 2 == 0


def _rx(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


# token_env, password_file, existingSecret, secretName, tokenUrl: the name says it is a reference
REFERENCE = re.compile(r"(?i)(_?(env|file|path|name|ref|url|uri|header|field|label|prefix|length|ttl|type|cookie)|existing_?secret)"
                       r"[\"']?\s*(=>|:=|=|:)|/passwd[\"']?\s*:")


def _real_secret(m: re.Match) -> bool:
    if REFERENCE.search(m.group(0)[:m.start("v") - m.start()]):
        return False
    v = m.group("v").strip().strip("\"'")
    if len(v) < 6 or PLACEHOLDER.match(v) or v[0] in "{$<%@&*!|>" or "{{" in v or "${" in v:
        return False
    if re.search(r"(\w\(|\)$|\[|::|->|^(os|env|process|config|settings|self|this|var|local|data|module)\.)", v):
        return False                                            # code, not a value
    return not re.fullmatch(r"/[\w./\-]+|https?://\S+|[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", v)   # path, URL, env name


_KEYWORD = r"(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key)"

RULES: list[Rule] = [
    # -- secrets
    Rule("SRC001", "critical", SECRET, "Private key in the repository.",
         _rx(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----")),
    Rule("SRC002", "critical", SECRET, "Access token of a known service in the code.",
         _rx(r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|glpat-[A-Za-z0-9_\-]{20,}"
             r"|xox[abprs]-[A-Za-z0-9-]{20,}|[sr]k_live_[A-Za-z0-9]{20,}|sha256~[A-Za-z0-9_\-]{40,})")),
    Rule("SRC003", "high", SECRET, "Possible hardcoded password, secret or token.",
         _rx(rf"""(?i)[\w.\-]*{_KEYWORD}\w{{0,12}}["']?\s*(?:=>|:=|=|:)\s*(?P<v>"[^"\n]+"|'[^'\n]+')"""),
         check=_real_secret),
    Rule("SRC003", "high", SECRET, "Possible hardcoded password, secret or token.",
         _rx(rf"""(?i)^\s*(?:export\s+|-\s+)?[\w.\-]*{_KEYWORD}\s*[:=]\s*(?P<v>[^\s"'#][^\s#]*)\s*(?:#.*)?$"""),
         YAML + CONF, check=_real_secret),
    Rule("SRC004", "high", SECRET, "User name and password inside a URL.",
         _rx(r"\b[a-z][a-z0-9+]{2,15}://[^/\s:@\"'{}$<>]+:(?P<v>[^/\s:@\"'{}$<>]{3,})@[\w.\-]+"),
         check=lambda m: not PLACEHOLDER.match(m.group("v")) and m.group("v").lower() not in ("pass", "pwd")),
    # -- cryptography
    Rule("SRC010", "high", CRYPTO, "TLS certificate verification is switched off.",
         _rx(r"verify\s*=\s*False\b|InsecureSkipVerify\s*[:=]\s*true|rejectUnauthorized['\"]?\s*:\s*false"
             r"|NODE_TLS_REJECT_UNAUTHORIZED\W+0|_create_unverified_context|CERT_NONE\b"
             r"|CURLOPT_SSL_VERIFY(PEER|HOST)\W+(false|0)\b|\bcurl\b[^|;#]*\s(-[a-zA-Z]*k[a-zA-Z]*|--insecure)\s"
             r"|\bwget\b[^|;#]*--no-check-certificate|sslVerify\s*=?\s*false"
             r"|(?i:\b(insecure_skip_verify|tls_skip_verify|insecure_skip_tls_verify)\s*[:=]\s*true)"
             r"|\bvalidate_certs\s*[:=]\s*(false|no)\b|\bverify_ssl\s*[:=]\s*(?i:false|no)\b"
             r"|--insecure-skip-tls-verify(=true)?\b")),
    Rule("SRC011", "medium", CRYPTO, "MD5 or SHA-1 is used.",
         _rx(r"hashlib\.(md5|sha1)\s*\(|hashlib\.new\(\s*['\"](md5|sha1)|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\""
             r"|createHash\(\s*['\"](md5|sha1)|\b(md5|sha1)\.(New|Sum)\s*\(|(?<![\w>:.$])(md5|sha1)\s*\(\s*\$"),
         unless=_rx(r"usedforsecurity\s*=\s*False")),
    Rule("SRC012", "high", CRYPTO, "Broken cipher or mode (DES, RC4 or ECB).",
         _rx(r"\bMODE_ECB\b|modes\.ECB\(|[\"'](AES|DES|DESede)/ECB|\b(DES3?|ARC4)\.new\(|(?i:['\"](aes-\d+-ecb|des-(cbc|ecb)|rc4)['\"])")),
    Rule("SRC013", "high", CRYPTO, "A TLS version older than 1.2 is allowed.",
         _rx(r"PROTOCOL_(TLSv1|TLSv1_1|SSLv[23])\b|\bVersion(TLS10|TLS11|SSL30)\b|TLSVersion\.(TLSv1|TLSv1_1|SSLv3)\b"
             r"|ssl_protocols[^;#]*\b(SSLv[23]|TLSv1(\.1)?)(?=[\s;])|^\s*SSLProtocol\s+(?!.*-all)[^#]*\+?(SSLv3|TLSv1(\.1)?)(?=\s|$)"),
         unless=_rx(r"SSLProtocol.*-TLSv1\b")),
    # -- injection and unsafe input
    Rule("SRC020", "high", DEV, "A shell command is built in code (command injection).",
         _rx(r"\bshell\s*=\s*True\b|\bos\.(system|popen)\(\s*(?!['\"][^'\"{%+]*['\"]\s*\))"), PY,
         check=_outside_string),
    Rule("SRC020", "high", DEV, "A shell command is built in code (command injection).",
         _rx(r"\b(exec|execSync)\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"), JS, unless=_rx(r"\.exec\(")),
    Rule("SRC020", "high", DEV, "A shell command is built in code (command injection).",
         _rx(r"(?<![\w>:$])(shell_exec|passthru|system|exec|popen|proc_open)\s*\([^)]*\$"), PHP,
         unless=_rx(r"escapeshell(arg|cmd)")),
    Rule("SRC021", "high", DEV, "eval() runs text as code.",
         _rx(r"(?<![\w.$>])eval\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))"), PY + JS + PHP,
         check=_outside_string),
    Rule("SRC022", "high", DEV, "An SQL statement is built from strings (SQL injection).",
         _rx(r"""(?i)\bf["'][^"']*\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b[^"']*\{"""
             r"""|["'][^"']*\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b[^"']*["']\s*(\+|%\s*[\w(]|\.format\()"""),
         PY + JS + (".java", ".kt", ".go", ".rb", ".cs")),
    Rule("SRC022", "high", DEV, "An SQL statement is built from strings (SQL injection).",
         _rx(r"""(?i)["'][^"']*\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b([^"']*\$\w|[^"']*["']\s*\.\s*\$)"""),
         PHP),
    Rule("SRC023", "high", DEV, "Data is deserialised in a way that can run code.",
         _rx(r"\b(c?[pP]ickle|dill|marshal)\.loads?\(|yaml\.(unsafe_load|full_load)\(|\byaml\.load(_all)?\((?!.*Loader\b)"
             r"|\byaml\.load(_all)?\(.*Loader\s*=\s*(yaml\.)?(C|Unsafe|Full|CUnsafe|CFull)?Loader\b"), PY),
    Rule("SRC023", "high", DEV, "Data is deserialised in a way that can run code.",
         _rx(r"\bunserialize\s*\(\s*\$|new\s+ObjectInputStream\("), PHP + (".java", ".kt"),
         unless=_rx(r"allowed_classes")),
    Rule("SRC024", "medium", DEV, "HTML is written without escaping (cross-site scripting).",
         _rx(r"\.(innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*['\"][^'\"]*['\"]\s*;?\s*$)|dangerouslySetInnerHTML|\bv-html="
             r"|document\.write\("), JS + (".html",)),
    Rule("SRC024", "medium", DEV, "HTML is written without escaping (cross-site scripting).",
         _rx(r"\{!!.+!!\}|\|\s*safe\s*\}\}|<\?=\s*\$_(GET|POST|REQUEST|COOKIE)|echo\s+\$_(GET|POST|REQUEST|COOKIE)"),
         PHP + (".html", ".j2", ".jinja", ".twig")),
    # -- configuration
    Rule("SRC030", "medium", HARD, "Debug mode is on.",
         _rx(r"^\s*DEBUG\s*=\s*True\b|\bapp\.run\([^)]*debug\s*=\s*True|^\s*APP_DEBUG\s*=\s*(?i:true)\b"),
         PY + CONF),
    Rule("SRC031", "medium", NET, "Any website may call this API (CORS *).",
         _rx(r"Access-Control-Allow-Origin['\"]?\]?\s*[:,=]?\s*['\"]?\*|allow_origins\s*=\s*\[\s*['\"]\*|CORS_ALLOW_ALL_ORIGINS\s*=\s*True")),
    Rule("SRC032", "high", NET, "A firewall rule is open to the whole internet.",
         _rx(r"(cidr_blocks|ipv6_cidr_blocks|source_ranges|source_address_prefix|remote_ip_prefix)\s*=\s*\[?\s*\"(0\.0\.0\.0/0|::/0|\*)\""),
         (".tf", ".tofu")),
    Rule("SRC033", "medium", ACCESS, "Files are made writable for everyone (mode 777).",
         _rx(r"\bchmod\s+(-\w+\s+)*0?777\b|\bmode:\s*['\"]?0?777\b|os\.chmod\([^)]*0o777")),
    Rule("SRC034", "medium", CHANGE, "A script from the internet is run without checking it.",
         _rx(r"\b(curl|wget)\b[^|#;]*https?://[^|#;]*\|\s*(sudo\s+(-\w+\s+)*)?(ba|z|da|k)?sh\b"
             r"|\b(ba|z)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*curl\b"),
         unless=_rx(r"/[0-9a-f]{40}/")),        # a full commit hash in the URL cannot change
    Rule("SRC035", "high", HARD, "The container runtime socket is mounted (full control of the host).",
         _rx(r"/var/run/(docker|crio/crio|containerd/containerd)\.sock"), YAML),
]


# --------------------------------------------------------------------------------------------
def scan(files: dict[str, str], name: str, whole_tree: bool = False) -> Result:
    res = Result("code", name)
    ignored = 0
    globs = [g for g in (line.split("#")[0].strip() for line in files.get(".bioignore", "").split("\n")) if g]
    if globs:
        keep = {p: t for p, t in files.items()
                if not any(fnmatch.fnmatch(p, g) or p.startswith(g.rstrip("/") + "/") for g in globs)}
        res.notes.append(f"{len(files) - len(keep)} file(s) not scanned because of .bioignore: {', '.join(globs)}")
        files = keep
    raw: list[Finding] = _pipeline_checks(files, res)
    for path, text in files.items():
        raw += _line_rules(path, text)
        base = PurePosixPath(path).name
        if _is_dockerfile(base):
            raw += _dockerfile(path, text)
        if path.startswith(".github/workflows/") and path.endswith(YAML):
            raw += _workflow(path, text)
        if base.startswith(".gitlab-ci") and path.endswith(YAML):
            raw += _gitlab(path, text)
        if re.search(r"(^|[.\-])compose([.\-].*)?\.ya?ml$", base):
            raw += _compose(path, text)
    if whole_tree:
        raw += _hygiene(files)

    taken = {(f.target, f.line): f.rule for f in raw if f.line and not f.rule.startswith("SRC")}
    lines_of: dict[str, list[str]] = {}
    for f in raw:
        # the pipeline checks and the line rules can see the same problem; report it once
        other = taken.get((f.target, f.line))
        if (f.rule, other) in {("SRC003", "ANS001"), ("SRC003", "OCP008"), ("SRC003", "DKR003"), ("SRC010", "ANS002")}:
            continue
        if f.target not in lines_of:
            lines_of[f.target] = files.get(f.target, "").split("\n")
        lines = lines_of[f.target]
        if f.line and _is_ignored(lines, f.line, f.rule):
            ignored += 1
            continue
        if TEST_PATH.search(f.target) and f.rule not in ("SRC001", "SRC002") and f.severity not in ("low", "info"):
            # test data and examples: worth a look, but not what to fix first
            f.severity, f.message = "low", f.message + " (test or example file)"
        if f.line:
            f.snippet = redact(lines[f.line - 1]).strip()[:300]
            lo, hi = max(1, f.line - 3), min(len(lines), f.line + 3)
            f.context = redact("\n".join(line[:300] for line in lines[lo - 1:hi]))
        res.findings.append(f)
    if ignored:
        res.notes.append(f"{ignored} finding(s) accepted in the code with bio-ignore")
    kinds: dict[str, int] = {}
    for p in files:
        ext = PurePosixPath(p).suffix.lower() or PurePosixPath(p).name
        kinds[ext] = kinds.get(ext, 0) + 1
    res.stats = {"files": len(files), "lines": sum(t.count("\n") + 1 for t in files.values()),
                 "types": dict(sorted(kinds.items(), key=lambda k: -k[1])[:8])}
    return res.finish()


def _is_ignored(lines: list[str], line: int, rule: str) -> bool:
    for n in (line, line - 1):
        m = IGNORE.search(lines[n - 1]) if n >= 1 else None
        if m and rule in re.split(r"[,\s]+", m.group(1)):
            return True
    return False


def _suffix(path: str) -> str:
    base = PurePosixPath(path).name.lower()
    return ".env" if base == ".env" or base.startswith(".env.") else PurePosixPath(base).suffix


def _line_rules(path: str, text: str) -> list[Finding]:
    ext = _suffix(path)
    out = []
    active = [r for r in RULES if (ext in r.ext if r.ext else ext not in PROSE or r.id in ("SRC001", "SRC002"))]
    for n, line in enumerate(text.split("\n"), 1):
        if len(line) > 2000:        # minified or data
            continue
        comment = bool(COMMENT.match(line))
        hit: set[str] = set()
        for r in active:
            if r.id in hit or (comment and r.category != SECRET):
                continue
            m = r.pattern.search(line)
            if not m or (r.unless and r.unless.search(line)) or (r.check and not r.check(m)):
                continue
            hit.add(r.id)
            out.append(Finding(r.id, r.category, r.severity, r.message, path, n))
    return out


# -- Dockerfile, CI, Compose, repository ------------------------------------------------------
def _is_dockerfile(base: str) -> bool:
    return bool(re.fullmatch(r"(Dockerfile|Containerfile)(\..+)?|.+\.(Dockerfile|dockerfile)", base))


def _dockerfile(path: str, text: str) -> list[Finding]:
    out, stages, user, last_from = [], set(), "", 0
    for n, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if m:
            image, last_from, user = m.group(1), n, ""
            if image.lower() not in stages and image != "scratch" and "$" not in image and "@" not in image:
                tag = image.rsplit("/", 1)[-1].partition(":")[2]
                if tag in ("", "latest"):
                    out.append(Finding("DKR001", CHANGE, "medium", f"Base image '{image}' has no fixed version.", path, n))
            if m.group(2):
                stages.add(m.group(2).lower())
        m = re.match(r"\s*USER\s+(\S+)", line, re.I)
        if m:
            user = m.group(1)
        m = re.match(rf"(?i)\s*(ENV|ARG)\s+\w*{_KEYWORD}\w*(=|\s+)(?P<v>\S+)", line)
        if m and _real_secret(m):
            out.append(Finding("DKR003", SECRET, "high", "A secret is baked into the image with ENV or ARG.", path, n))
        if re.match(r"\s*ADD\s+(--\S+\s+)*https?://", line, re.I) and "--checksum=" not in line:
            out.append(Finding("DKR004", CHANGE, "low", "ADD downloads a file without checking it.", path, n))
    if last_from and user.split(":")[0] in ("", "root", "0"):
        out.append(Finding("DKR002", ACCESS, "medium", "The container runs as root (no USER in the final stage).", path, last_from))
    return out


def _workflow(path: str, text: str) -> list[Finding]:
    out = []
    lines = text.split("\n")
    for n, line in enumerate(lines, 1):
        m = re.match(r"\s*(?:-\s+)?uses:\s*[\"']?([^\s\"'#]+)", line)
        if m and not m.group(1).startswith(("./", "docker://")) and not re.search(r"@[0-9a-f]{40}$", m.group(1)):
            out.append(Finding("CIC001", CHANGE, "low", f"Action '{m.group(1)}' is not pinned to a commit.", path, n))
        if "pull_request_target" in text and re.search(r"ref:.*github\.event\.pull_request\.head\.|ref:.*github\.head_ref", line):
            out.append(Finding("CIC002", ACCESS, "high",
                               "pull_request_target checks out the code of the pull request with access to secrets.", path, n))
        if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit)\.(title|body|message)", line) \
                and not re.match(r"\s*[A-Za-z_][\w\-]*:\s*[\"']?\$\{\{", line):
            out.append(Finding("CIC004", DEV, "high", "Text of an issue or pull request is pasted into a script.", path, n))
    if not re.search(r"^\s*permissions:", text, re.M):
        out.append(Finding("CIC003", ACCESS, "low", "The workflow does not limit its token (no permissions block).", path, 1))
    return out


def _gitlab(path: str, text: str) -> list[Finding]:
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        m = re.match(r"\s*(?:-\s+)?(?:image|name):\s*[\"']?([\w.\-/:]+)[\"']?\s*$", line)
        if m and ("/" in m.group(1) or "image" in line) and \
                m.group(1).rsplit("/", 1)[-1].partition(":")[2] in ("", "latest"):
            out.append(Finding("CIC005", CHANGE, "medium", f"CI image '{m.group(1)}' has no fixed version.", path, n))
    return out


def _compose(path: str, text: str) -> list[Finding]:
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        if re.match(r"\s*privileged:\s*true\b", line):
            out.append(Finding("CMP001", HARD, "high", "A Compose service runs privileged.", path, n))
        if re.match(r"\s*network_mode:\s*[\"']?host\b", line):
            out.append(Finding("CMP002", NET, "medium", "A Compose service uses the network of the host.", path, n))
        m = re.match(r"\s*image:\s*[\"']?([\w.\-/:]+)[\"']?\s*$", line)
        if m and m.group(1).rsplit("/", 1)[-1].partition(":")[2] in ("", "latest"):
            out.append(Finding("CMP003", CHANGE, "medium", f"Image '{m.group(1)}' has no fixed version.", path, n))
    return out


def _hygiene(files: dict[str, str]) -> list[Finding]:
    low = {p.lower() for p in files}
    out = []
    if not low & {"security.md", ".github/security.md", "docs/security.md"}:
        out.append(Finding("GOV001", INCIDENT, "low", "No SECURITY.md: nobody can see how to report a leak.", "SECURITY.md"))
    deps = {"requirements.txt", "pyproject.toml", "package.json", "composer.json", "go.mod", "pom.xml", "cargo.toml",
            "gemfile", "dockerfile", "chart.yaml", "build.gradle"}
    has_deps = any(p.rsplit("/", 1)[-1] in deps for p in low)
    bots = {"renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", ".github/renovate.json",
            ".github/renovate.json5", ".gitlab/renovate.json", ".github/dependabot.yml", ".github/dependabot.yaml"}
    if has_deps and not low & bots:
        out.append(Finding("GOV002", PATCH, "low", "No automatic dependency updates (Renovate or Dependabot).", "renovate.json"))
    return out


# -- the checks of bio_pipeline_check.py -------------------------------------------------------
_WORKLOAD = re.compile(r"^\s*kind:\s*[\"']?(Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob|DeploymentConfig)\b", re.M)
_MANIFEST = re.compile(r"^kind:\s*\S", re.M)
_ANSIBLE = re.compile(r"^-\s+(name|hosts|import_playbook|ansible\.builtin\.\w+|block)\s*:", re.M)
_ANSIBLE_DIR = re.compile(r"(^|/)(tasks|handlers|playbooks|roles)/")

# where in the file a finding of the pipeline checks is; || separates a first and second choice
_LOCATE = {
    "HLM001": r"^\s*tag: || ^image:", "HLM002": r"image:.*:latest", "HLM003": r"privileged:\s*true",
    "HLM004": r"runAsNonRoot:\s*false || ^\s*containers:", "HLM005": r"runAsUser:\s*0\b", "HLM006": r"hostNetwork:\s*true",
    "HLM007": r"host(PID|IPC):\s*true", "HLM008": r"allowPrivilegeEscalation:\s*true", "HLM009": r"-\s*[\"']?ALL\b",
    "HLM010": r"readOnlyRootFilesystem:\s*false", "HLM011": r"^\s*containers:", "HLM012": r"^\s*containers:",
    "HLM013": r"^\s*containers:", "OCP001": r"kind:\s*[\"']?Route", "OCP002": r"insecureEdgeTerminationPolicy",
    "OCP003": r"allowPrivilegedContainer:\s*true", "OCP004": r"allowHost(Network|PID|Ports):\s*true",
    "OCP005": r"runAsUser:", "OCP006": r"allowPrivilegeEscalation:\s*true", "OCP007": r"^\s*domain:|kind:\s*VirtualMachine",
    "OCP008": r"password:", "OCP009": r"userData:|cloudInit", "OCP010": r"runStrategy:", "ANS002": r"validate_certs:",
    "ANS004": r"become:", "ANS005": r"StrictHostKeyChecking",
}


def _pipeline_checks(files: dict[str, str], res: Result) -> list[Finding]:
    yamls = {p: t for p, t in files.items() if p.endswith(YAML)}
    out: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="bio-") as tmp:
        root = Path(tmp)
        for p, t in yamls.items():
            dest = root / p
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(t, encoding="utf-8")
        helm, ocp, ansible = pipeline.HelmChecker(), pipeline.OpenShiftChecker(), pipeline.AnsibleChecker()

        def run(what: str, call):
            try:
                return call()
            except Exception as exc:  # noqa: BLE001 - one odd file must not end the scan
                res.gaps.append(f"{what}: could not be checked ({exc.__class__.__name__})")
                return []

        charts = sorted(str(PurePosixPath(p).parent) for p in yamls if PurePosixPath(p).name == "Chart.yaml")
        found = []
        for c in charts:
            values = yamls.get(f"{c}/values.yaml" if c != "." else "values.yaml", "")
            for f in run(f"chart {c}", lambda c=c: helm.check_chart(root / c)):
                # templates usually take these from values.yaml with toYaml
                if f.check_id == "HLM004" and "ontbreekt" in f.message and re.search(r"runAsNonRoot:\s*true", values):
                    continue
                # an empty tag that falls back to the appVersion of the chart is a fixed version
                if f.check_id == "HLM001" and not re.search(r"^\s*tag:\s*[\"']?latest", values, re.M) and any(
                        ".Chart.AppVersion" in t for p, t in files.items() if p.startswith("" if c == "." else c + "/")):
                    continue
                found.append(f)
        for p, t in yamls.items():
            if any(c == "." or p.startswith(c + "/") for c in charts):
                continue
            full = root / p
            if _MANIFEST.search(t):
                found += run(p, lambda full=full: ocp.check_manifest_text(full))
                if _WORKLOAD.search(t):
                    found += run(p, lambda full=full: helm._check_template_text(full))
            elif not p.startswith((".github/", ".gitlab")) and "compose" not in p \
                    and (_ANSIBLE.search(t) or _ANSIBLE_DIR.search(p)):
                found += run(p, lambda full=full: ansible.check_file(full))
        prefix = f"{root}/"
        seen_tasks: dict[tuple, int] = {}
        for f in found:
            d = f.to_dict()
            d["file"] = d["file"].removeprefix(prefix)
            d["message"] = d["message"].replace(prefix, "")
            n = _nth(seen_tasks, (d["check_id"], d["file"], d["message"]))
            d["line"] = _find_line(d, files.get(d["file"], ""), n)
            g = from_script_finding(d, "code")
            out.append(g)
    # a play with a `name` is looked at both as a play and as a task: one finding is enough
    uniq = {}
    for g in out:
        uniq.setdefault((g.rule, g.target, g.line, g.message), g)
    return list(uniq.values())


def _nth(seen: dict, key: tuple) -> int:
    seen[key] = seen.get(key, 0) + 1
    return seen[key]


def _find_line(d: dict, text: str, nth: int) -> int:
    """The line of a finding: the pipeline checks look at whole files and do not report one."""
    lines = text.split("\n")
    rule, msg = d["check_id"], d["message"]
    start, pat = 0, _LOCATE.get(rule)
    if rule.startswith("ANS") and rule != "ANS000":
        task = re.search(r"Task '(.*?)' (disables|verwerkt|gebruikt|schakelt)", msg, re.S)
        if task:
            heads = [i for i, line in enumerate(lines)
                     if re.match(rf"\s*-?\s*name:\s*[\"']?{re.escape(task.group(1))}[\"']?\s*$", line)]
            if heads:
                start = heads[min(nth, len(heads)) - 1]
        key = re.search(r"(?:var|veld) \(?'(.+?)'", msg)
        if key:
            pat = rf"^\s*(-\s+)?[\"']?{re.escape(key.group(1))}[\"']?\s*:"
    if not pat:
        return 0
    for choice in pat.split(" || "):
        rx = re.compile(choice, re.I)
        for i in range(start, len(lines)):
            if rx.search(lines[i]):
                return i + 1
    return start + 1 if start else 0
