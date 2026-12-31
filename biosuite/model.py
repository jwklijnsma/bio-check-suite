"""One finding format for every source: code, cluster and host reports."""

from __future__ import annotations

import dataclasses
import hashlib
import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Values that must never end up in a report: reports get mailed, committed and pasted.
_TOKEN = re.compile(
    r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|[sr]k_live_[A-Za-z0-9]{16,}"
    r"|sha256~[A-Za-z0-9_\-]{30,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*)")
_ASSIGN = re.compile(
    r"""(?ix)([\w.\-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)[\w\-]*
        ["']?\s*(?::=|=>|[:=])\s*|\b(?:ENV|ARG)\s+\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\w*[ =]+)
        ("[^"]*"|'[^']*'|[^\s,;}\])]+)""")
_URL_CRED = re.compile(r"(://[^/\s:@\"']+:)([^@/\s\"']+)(@)")
_PEM_BODY = re.compile(r"^\s*[\"']?[A-Za-z0-9+/=]{40,}[\"']?\s*$")


def _mask(value: str) -> str:
    quote = value[0] if value[:1] in "\"'" else ""
    inner = value.strip("\"'")
    if not inner or inner.lower() in ("true", "false", "null", "none", "yes", "no", "|", ">", "|-", ">-") \
            or inner[0] in "{$<" or "(" in inner or "[" in inner:
        return value            # a reference, a call or a flag, not a value
    return f"{quote}***{quote}"


def redact(text: str) -> str:
    """Mask secret values, keeping the line readable enough to find it back."""
    out = []
    for line in text.split("\n"):
        line = _TOKEN.sub(lambda m: m.group(1)[:4] + "***", line)
        line = _URL_CRED.sub(r"\1***\3", line)
        line = _ASSIGN.sub(lambda m: m.group(1) + _mask(m.group(2)), line)
        if _PEM_BODY.match(line):
            line = "***"
        out.append(line)
    return "\n".join(out)


@dataclasses.dataclass
class Finding:
    rule: str
    category: str               # generic BIO2 control category (Dutch, as in the scripts)
    severity: str               # one of SEVERITIES
    message: str
    target: str                 # file, or object such as "route/web (shop)"
    line: int = 0
    snippet: str = ""           # the line itself, redacted
    context: str = ""           # a few lines around it, redacted
    source: str = "code"        # code | cluster | host
    id: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)

    @property
    def where(self) -> str:
        return f"{self.target}:{self.line}" if self.line else self.target


@dataclasses.dataclass
class Result:
    """What a scan produced, before it becomes a plan."""
    kind: str                   # code | cluster | host
    name: str                   # repo, cluster or host name
    findings: list[Finding] = dataclasses.field(default_factory=list)
    gaps: list[str] = dataclasses.field(default_factory=list)      # what could NOT be checked
    notes: list[str] = dataclasses.field(default_factory=list)
    stats: dict = dataclasses.field(default_factory=dict)

    def finish(self) -> "Result":
        """Give findings a stable id (independent of line numbers) and sort them."""
        seen: dict[str, int] = {}
        for f in self.findings:
            key = "|".join((f.source, f.rule, f.target, f.snippet.strip()))
            n = seen[key] = seen.get(key, 0) + 1
            f.id = hashlib.sha256(f"{key}|{n}".encode()).hexdigest()[:12]
        self.findings.sort(key=lambda f: (RANK[f.severity], f.rule, f.target, f.line))
        return self


def from_script_finding(f, source: str) -> Finding:
    """A Finding of one of the standalone scripts (object or its JSON) in our format."""
    d = f if isinstance(f, dict) else f.to_dict()
    sev = str(d.get("severity", "info")).lower()
    return Finding(rule=str(d.get("check_id", "?"))[:40], category=str(d.get("control_category", ""))[:120],
                   severity=sev if sev in RANK else "info", message=str(d.get("message", ""))[:4000],
                   target=str(d.get("location") or d.get("file") or "")[:500],
                   line=int(d.get("line") or 0), source=source)
