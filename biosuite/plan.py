"""Findings in, plan out: plan.md for people (and coding agents), JSON and SARIF for tools."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from . import __version__
from .catalog import ISO, fix_for
from .model import RANK, SEVERITIES, Finding, Result

ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}
PHASES = (("Now", "critical and high", ("critical", "high")), ("Next", "medium", ("medium",)), ("Later", "low", ("low",)))
EFFORT = {"S": "minutes", "M": "about an hour", "L": "a day or more"}
DISCLAIMER = ("Automatic check, no proof of compliance. The control numbers follow ISO/IEC 27002:2022, which part 2 of BIO2 "
              "uses as well; compare with the official text on bio-overheid.nl.")


def build(res: Result) -> dict:
    """The plan as plain data: what the web UI shows, what is stored and what the reports are made from."""
    groups: dict[str, list[Finding]] = {}
    gaps = list(res.gaps)
    for f in res.findings:
        if f.severity == "info":        # the scripts report "could not check" this way
            gaps.append(f"{f.rule} {f.message}")
        else:
            groups.setdefault(f.rule, []).append(f)
    steps = []
    for rule, items in groups.items():
        fix = fix_for(rule)
        worst = min(items, key=lambda f: RANK[f.severity]).severity
        steps.append({"rule": rule, "title": fix.title, "severity": worst, "effort": EFFORT[fix.effort],
                      "category": items[0].category, "iso": fix.iso, "iso_title": ISO.get(fix.iso, ""),
                      "why": fix.why, "do": list(fix.do), "check": list(fix.check), "code": fix.code, "lang": fix.lang,
                      "risk": fix.risk, "findings": [f.id for f in items], "ai": None})
    order = {"minutes": 0, "about an hour": 1, "a day or more": 2}
    steps.sort(key=lambda s: (RANK[s["severity"]], order[s["effort"]], -len(s["findings"]), s["rule"]))
    counts = {s: 0 for s in SEVERITIES[:-1]}
    for items in groups.values():
        for f in items:
            counts[f.severity] += 1
    return {"version": __version__, "kind": res.kind, "name": res.name,
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "counts": counts, "steps": steps,
            "findings": [f.to_dict() for f in res.findings if f.severity != "info"],
            "gaps": gaps, "notes": list(res.notes), "stats": res.stats}


# --------------------------------------------------------------------------------------------
def _code(text: str) -> str:
    """Inline code that survives backticks in the text."""
    text = text.replace("\n", " ")
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _plain(text: str) -> str:
    """Text from a scanned repo or cluster: must not become markup or links in the report."""
    return re.sub(r"([\\`*_\[\]<>|#!])", r"\\\1", re.sub(r"\s+", " ", text)).strip()


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def to_markdown(plan: dict, done: set[str] | frozenset[str] = frozenset(), max_places: int = 50) -> str:
    by_id = {f["id"]: f for f in plan["findings"]}
    what = {"code": "Code", "cluster": "Cluster", "host": "Host"}[plan["kind"]]
    out = [f"# BIO plan: {_plain(plan['name'])}", ""]
    st = plan.get("stats") or {}
    facts = [f"{what} scan of {plan['created'][:16].replace('T', ' ')} UTC"]
    if st.get("commit"):
        facts.append(f"commit {_code(st['commit'])}")
    if st.get("files"):
        facts.append(f"{st['files']} files, {st['lines']} lines")
    out += [" · ".join(facts), ""]
    total = len(plan["findings"])
    if total:
        chips = " · ".join(f"{ICON[s]} {n} {s}" for s, n in plan["counts"].items() if n)
        out += [f"**{total} finding{'s' * (total != 1)} in {len(plan['steps'])} step{'s' * (len(plan['steps']) != 1)}:** {chips}", ""]
    diff = plan.get("diff")
    if diff:
        out += [f"Since the previous scan: {diff['new']} new, {diff['fixed']} fixed.", ""]
    if plan["gaps"]:
        out += [f"> ⚠️ This scan is not complete: {len(plan['gaps'])} thing(s) could not be checked, see [Not checked](#not-checked).", ""]
    if not plan["steps"]:
        out += ["No findings in what was checked. ✅", ""]

    n = 0
    for name, label, sevs in PHASES:
        steps = [s for s in plan["steps"] if s["severity"] in sevs]
        if not steps:
            continue
        out += [f"## {name} ({label})", ""]
        for s in steps:
            n += 1
            items = [by_id[i] for i in s["findings"] if i in by_id]
            out += [f"### {n}. {s['title']}", ""]
            out.append(f"- [{'x' if s['rule'] in done else ' '}] Done")
            iso = f" · ISO 27002 {s['iso']} {s['iso_title']}" if s["iso"] else ""
            out += [f"- {ICON[s['severity']]} {s['severity']} · {_code(s['rule'])} · {_plain(s['category'])}{iso} · effort: {s['effort']}", ""]
            if s["why"]:
                out += [f"**Why:** {s['why']}", ""]
            out += [f"**Where** ({len(items)}):", ""]
            for f in items[:max_places]:
                place = _code(f"{f['target']}:{f['line']}" if f["line"] else f["target"])
                detail = _code(f["snippet"]) if f["snippet"] else _plain(f["message"])
                out.append(f"- {place} {detail}")
            if len(items) > max_places:
                out.append(f"- and {len(items) - max_places} more, see the JSON report")
            out += ["", "**Do:**", ""] + [f"{i}. {a}" for i, a in enumerate(s["do"], 1)] + [""]
            if s["code"]:
                out += [f"```{s['lang']}", s["code"], "```", ""]
            ai = s.get("ai")
            if ai:
                out += [f"**Suggestion for this case** (by {_code(ai['model'])}, check it before you use it):", ""]
                out += [f"- {_plain(a)}" for a in ai["advice"]] + [""]
                if ai.get("example"):
                    fence = _fence(ai["example"])
                    out += [fence, ai["example"], fence, ""]
            if s["risk"]:
                out += [f"> ⚠️ **Risk:** {s['risk']}", ""]
            if s["check"]:
                out += ["**Check:**", ""] + [f"- {c}" for c in s["check"]] + [""]
    if plan["gaps"]:
        out += ["## Not checked", ""] + [f"- {_plain(g)}" for g in plan["gaps"]] + [""]
    if plan["notes"]:
        out += ["## Notes", ""] + [f"- {_plain(x)}" for x in plan["notes"]] + [""]
    out += ["---", "", f"BIO Check Suite {plan['version']}. {DISCLAIMER}"]
    return "\n".join(out) + "\n"


def to_json(plan: dict) -> str:
    return json.dumps(plan, indent=2, ensure_ascii=False) + "\n"


def to_sarif(plan: dict) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = [{"id": s["rule"], "shortDescription": {"text": s["title"]}, "help": {"text": " ".join(s["do"])}} for s in plan["steps"]]
    results = []
    for f in plan["findings"]:
        loc: dict = {"artifactLocation": {"uri": f["target"]}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["rule"], "level": level[f["severity"]], "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": loc}], "partialFingerprints": {"bioCheckSuite/v1": f["id"]}})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "bio-check-suite", "version": plan["version"],
                            "informationUri": "https://github.com/jwklijnsma/bio-check-suite", "rules": rules}},
        "results": results}]}, indent=2, ensure_ascii=False) + "\n"
