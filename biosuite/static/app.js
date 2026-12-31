"use strict";
/* The GUI, without a build step or dependencies. Text from scans only ever goes into text
   nodes (see h()), never into innerHTML. */

const SEVS = ["critical", "high", "medium", "low"];
const KIND = { code: "Code", cluster: "Cluster", host: "Host" };
const S = { status: null, sso: false, scans: [], scan: null, tab: "plan", form: "git", hide: new Set(), query: "", onlyNew: false, md: null, picked: [], open: new Set() };
let timer = 0;

// ---------------------------------------------------------------- helpers
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (["value", "checked", "disabled"].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}
// replaceChildren and append that skip empty parts, like h()
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false && k !== ""));
const $ = (id) => document.getElementById(id);

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-Bio": "1", ...(opts.body ? { "Content-Type": "application/json" } : {}) } });
  if (r.status === 401 && path !== "/api/login") { login(); throw new Error("Log in first"); }
  if (opts.text && r.ok) return r.text();
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `The server answered ${r.status}`);
  return data;
}
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });

function toast(text, bad) {
  const t = h("div", { class: `toast ${bad ? "bad" : "ok"}` }, h("span", {}, text));
  $("toasts").append(t);
  setTimeout(() => t.remove(), bad ? 8000 : 3500);
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
function ago(sec) {
  const d = Date.now() / 1000 - sec;
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return new Date(sec * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
// `code` in our own catalogue texts
const rich = (text) => text.split(/(`[^`]+`)/).map((p) => (p.length > 2 && p[0] === "`" ? h("code", {}, p.slice(1, -1)) : p));
const sevTag = (s) => h("span", { class: `sev sev-${s}` }, s);
const running = (s) => s.status === "queued" || s.status === "running";
const where = (f) => (f.line ? `${f.target}:${f.line}` : f.target);

function sevbar(counts) {
  const bar = h("div", { class: "sevbar", "aria-hidden": "true" });
  for (const s of SEVS) if (counts && counts[s]) { const p = h("span", { class: `bg-${s}` }); p.style.flexGrow = counts[s]; bar.append(p); }
  return bar;
}
function copyButton(text, label = "Copy") {
  return h("button", { class: "btn small copy", type: "button", onclick: async (e) => {
    const b = e.currentTarget;
    try { await navigator.clipboard.writeText(typeof text === "function" ? await text() : text); b.textContent = "Copied"; }
    catch { b.textContent = "Copy failed"; }
    setTimeout(() => { b.textContent = label; }, 1500);
  } }, label);
}
const codeblock = (text) => h("div", { class: "codeblock" }, copyButton(text), h("pre", {}, text));

// ---------------------------------------------------------------- login
async function login() {
  clearTimeout(timer);
  const info = await fetch("/api/login").then((r) => r.json()).catch(() => ({}));
  const err = h("div", { class: "form-error", role: "alert" });
  const input = h("input", { type: "password", "aria-label": "Access token", placeholder: "Access token", autocomplete: "current-password" });
  $("root").replaceChildren(h("div", { class: "center-box" }, h("img", { src: "/favicon.svg", width: 48, height: 48, alt: "" }), h("h1", {}, "BIO Check Suite"),
    info.sso
      ? [h("p", {}, "Log in with your organisation account."), h("a", { class: "btn primary big", href: "/auth/login" }, "Log in")]
      : [h("p", {}, "Enter the access token of this installation."),
        h("form", { onsubmit: async (e) => {
          e.preventDefault(); err.textContent = "";
          try { await post("/api/login", { token: input.value }); start(); } catch (x) { err.textContent = x.message; }
        } }, input, h("button", { class: "btn primary" }, "Log in")), err]));
  input.focus();
}

// ---------------------------------------------------------------- frame
function render() {
  const st = S.status;
  const main = h("main", { id: "main" });
  const id = location.hash.slice(1);
  $("root").replaceChildren(
    h("header", { class: "topbar" },
      h("a", { class: "brand", href: "#" }, h("img", { src: "/favicon.svg", alt: "" }), "BIO Check Suite", h("small", {}, `v${st.version}`)),
      h("div", { class: "status-pills" },
        h("span", { class: "pill" }, h("span", { class: `dot ${st.cluster ? "ok" : ""}` }), st.cluster ? `Cluster ${st.cluster_name || "connected"}` : "No cluster"),
        st.cluster && st.schedule_hours ? h("span", { class: "pill" }, `Scans every ${st.schedule_hours} h`) : null,
        st.model ? h("span", { class: "pill" }, h("span", { class: "dot ok" }), st.model) : null,
        st.sso ? h("a", { class: "pill keep", href: "/auth/logout" }, "Log out") : null)),
    h("div", { class: "layout" }, h("nav", { class: "sidebar", id: "sidebar", "aria-label": "Scans" }), main));
  sidebar();
  if (!id) newScan(main); else if (S.scan && S.scan.id === id) scanPage(main);
}

function sidebar() {
  const id = location.hash.slice(1);
  const side = $("sidebar");
  if (!side) return;
  side.replaceChildren(
    h("div", { class: "upload-box" }, h("a", { class: "btn primary upload-btn", href: "#", "aria-current": id ? null : "true" }, "+ New scan")),
    h("h2", {}, "Scans"),
    S.scans.length ? h("ul", { class: "repo-list" }, S.scans.map((s) => h("li", {}, h("button", { type: "button", "aria-current": s.id === id ? "true" : null, onclick: () => { location.hash = s.id; } },
      h("span", { class: "repo-name" }, running(s) ? h("span", { class: "dot run" }) : s.status === "failed" ? h("span", { class: "dot bad" }) : null, h("span", { class: "ellipsis" }, s.name), h("span", { class: "tag" }, KIND[s.kind])),
      h("div", { class: "repo-meta" }, `${ago(s.created)} · `, running(s) ? s.message : s.status === "failed" ? "failed" : plural(s.findings, "finding")),
      s.status === "done" && s.findings ? sevbar(s.counts) : null))))
      : h("p", { class: "empty-roots" }, "No scans yet."));
}

// ---------------------------------------------------------------- new scan
function newScan(main) {
  const st = S.status;
  const err = h("div", { class: "form-error", role: "alert" });
  const go = h("button", { class: "btn primary big" }, "Start scan");
  const ai = h("input", { type: "checkbox" });
  let body;       // () => request body
  const tabs = [["git", "Git repository"], ["upload", "Upload code"], ["cluster", "This cluster"], ["report", "Host report"]];
  const fields = h("div", { class: "card-body" });

  if (S.form === "git") {
    const url = h("input", { id: "url", type: "url", required: true, placeholder: "https://github.com/organisation/repository" });
    const ref = h("input", { id: "ref", placeholder: "default branch" });
    fields.append(h("div", { class: "field" }, h("label", { for: "url" }, "Repository URL"), url), h("div", { class: "field narrow" }, h("label", { for: "ref" }, "Branch or tag (optional)"), ref),
      h("p", { class: "muted small" }, st.git_hosts.includes("*") ? "Any https git server is allowed." : `Allowed: ${st.git_hosts.join(", ") || "none"}. More hosts: BIO_GIT_ALLOWED_HOSTS.`));
    body = async () => ({ type: "git", url: url.value, ref: ref.value });
  } else if (S.form === "upload") {
    const list = h("div", {});
    const show = () => {
      const size = S.picked.reduce((n, f) => n + f.file.size, 0);
      list.replaceChildren(S.picked.length ? h("div", { class: "picked" }, h("div", { class: "picked-head" }, h("b", {}, plural(S.picked.length, "file")), h("span", { class: "muted" }, `${(size / 1048576).toFixed(1)} MB`),
        h("button", { type: "button", class: "linklike", onclick: () => { S.picked = []; show(); } }, "Clear")), h("ul", {}, S.picked.slice(0, 8).map((f) => h("li", {}, h("span", { class: "mono ellipsis" }, f.name))), S.picked.length > 8 ? h("li", { class: "muted" }, `and ${S.picked.length - 8} more`) : null)) : "");
    };
    const pick = (dir) => {
      const i = h("input", { type: "file", multiple: true, webkitdirectory: dir });
      i.addEventListener("change", () => { addFiles([...i.files].map((file) => ({ name: file.webkitRelativePath || file.name, file }))); show(); });
      i.click();
    };
    const drop = h("div", { class: "drop-inner" }, h("div", { class: "drop-title" }, "Drop files or a zip here"), h("div", { class: "muted small" }, `Up to ${st.max_mb} MB. The code itself is not kept, only the lines around findings.`),
      h("div", { class: "drop-actions" }, h("button", { type: "button", class: "btn", onclick: () => pick(false) }, "Choose files"), h("button", { type: "button", class: "btn", onclick: () => pick(true) }, "Choose a folder")));
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); addFiles([...e.dataTransfer.files].map((file) => ({ name: file.name, file }))); show(); });
    fields.append(drop, list); show();
    body = async () => {
      if (!S.picked.length) throw new Error("Choose files first");
      const files = [];
      for (const f of S.picked) files.push({ name: f.name, data: await base64(f.file) });
      return { type: "upload", files };
    };
  } else if (S.form === "cluster") {
    fields.append(st.cluster
      ? h("p", {}, "Reads roles, namespaces, network policies, pods and routes or ingresses with the service account of this app. Nothing is changed.")
      : h("div", { class: "callout warn" }, "This app is not running in a cluster. Install it with the Helm chart to scan one."));
    go.disabled = !st.cluster;
    body = async () => ({ type: "cluster" });
  } else {
    const f = h("input", { type: "file", id: "report", accept: ".json,application/json", required: true });
    fields.append(h("p", {}, "Run the check on a RHEL 10 host and upload the result:"), codeblock("sudo python3 rhel10_bio_check.py --format json -o bio-report.json"),
      h("div", { class: "field gap" }, h("label", { for: "report" }, "Report (JSON)"), f), h("p", { class: "muted small" }, "Reports of openshift_bio_check.py work too."));
    body = async () => {
      let report;
      try { report = JSON.parse(await f.files[0].text()); } catch { throw new Error("That file is not JSON"); }
      return { type: "report", report };
    };
  }

  main.replaceChildren(h("div", { class: "new-plan" }, h("h1", {}, "New scan"), h("p", { class: "lead muted" }, "Find what does not meet the BIO2 baseline, and get a plan.md with the steps to fix it."),
    h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, label]) => h("button", { type: "button", role: "tab", "aria-selected": String(S.form === k), onclick: () => { S.form = k; newScan(main); } }, label))),
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = ""; go.disabled = true; go.textContent = "Starting…";
      try { const s = await post("/api/scans", { ...(await body()), ai: ai.checked }); S.picked = []; await refresh(); location.hash = s.id; }
      catch (x) { err.textContent = x.message; go.disabled = false; go.textContent = "Start scan"; }
    } }, h("div", { class: "card" }, fields),
    st.model ? h("div", { class: "opt-row" }, h("label", { class: "check" }, ai, `Let ${st.model} add suggestions to the plan (slower)`)) : null,
    h("div", { class: "submit-row" }, err, go))));
}
function addFiles(items) {
  const seen = new Set(S.picked.map((f) => f.name));
  S.picked.push(...items.filter((f) => !seen.has(f.name) && !/(^|\/)(node_modules|\.git|\.venv|vendor)\//.test(f.name)));
}
const base64 = (file) => new Promise((ok, no) => {
  const r = new FileReader();
  r.onload = () => ok(String(r.result).split(",")[1] || ""); r.onerror = () => no(new Error(`Cannot read ${file.name}`));
  r.readAsDataURL(file);
});

// ---------------------------------------------------------------- one scan
function scanPage(main) {
  const s = S.scan, p = s.plan;
  const facts = [KIND[s.kind], ago(s.created)];
  if (p) {
    if (p.stats.commit) facts.push(`commit ${p.stats.commit}`);
    if (p.stats.files) facts.push(plural(p.stats.files, "file"));
    if (p.stats.platform) facts.push(`${p.stats.platform} ${p.stats.version || ""}`.trim());
    if (p.diff) facts.push(`${p.diff.new} new, ${p.diff.fixed} fixed since the previous scan`);
  }
  const link = (f, label, primary) => h("a", { class: `btn ${primary ? "primary" : ""}`, href: `/api/scans/${s.id}/${f}`, download: f }, `↓ ${label}`);
  const head = h("div", { class: "repo-head" }, h("div", {}, h("h1", {}, s.name), h("div", { class: "repo-sub" }, facts.map((f) => h("span", {}, f)))),
    h("div", { class: "actions" }, p ? [link("plan.md", "plan.md", true), copyButton(() => api(`/api/scans/${s.id}/plan.md`, { text: true }), "Copy plan"), link("plan.json", "JSON"), link("plan.sarif", "SARIF")] : null,
      running(s) ? null : h("button", { class: "btn danger", type: "button", onclick: async () => {
        if (!confirm(`Delete the scan of ${s.name}?`)) return;
        try { await api(`/api/scans/${s.id}`, { method: "DELETE" }); location.hash = ""; await refresh(); } catch (x) { toast(x.message, true); }
      } }, "Delete")));
  if (!p) {
    main.replaceChildren(head, s.status === "failed"
      ? h("div", { class: "callout warn" }, h("b", {}, "The scan failed. "), s.error)
      : h("div", { class: "card" }, h("div", { class: "card-body" }, h("strong", {}, s.status === "queued" ? "Waiting for another scan" : "Scanning"), h("div", { class: "progress indeterminate" }, h("div", {})), h("div", { class: "muted small" }, s.message))));
    return;
  }
  const body = h("div", {});
  const tabs = [["plan", "Plan", p.steps.length], ["findings", "Findings", p.findings.length], ["gaps", "Not checked", p.gaps.length], ["md", "plan.md"]];
  fill(main, head,
    p.gaps.length ? h("div", { class: "callout warn" }, `This scan is not complete: ${plural(p.gaps.length, "thing")} could not be checked. `, h("button", { class: "linklike accent", type: "button", onclick: () => { S.tab = "gaps"; scanPage(main); } }, "Show")) : null,
    h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, label, n]) => h("button", { type: "button", role: "tab", "aria-selected": String(S.tab === k), onclick: () => { S.tab = k; scanPage(main); } }, label, n === undefined ? null : h("span", { class: "count" }, n)))), body);
  ({ plan: planTab, findings: findingsTab, gaps: gapsTab, md: mdTab })[S.tab](body, s);
}

const nothing = (text) => h("div", { class: "empty" }, h("h3", {}, "No findings"), text);

function planTab(body, s) {
  const p = s.plan, by = Object.fromEntries(p.findings.map((f) => [f.id, f]));
  if (!p.steps.length) { body.append(nothing(p.gaps.length ? "Nothing found in the part that could be checked." : "Nothing to fix in what was checked.")); return; }
  const fresh = new Set((p.diff && p.diff.new_ids) || []);
  const left = p.steps.filter((x) => !s.done.includes(x.rule)).length;
  body.append(h("div", { class: "summary-row" }, h("div", { class: "meta-chip left" }, h("span", { class: "done-count" }, `${p.steps.length - left} of ${p.steps.length}`), " steps done")));
  let n = 0;
  for (const [title, sevs] of [["Now", ["critical", "high"]], ["Next", ["medium"]], ["Later", ["low"]]]) {
    const steps = p.steps.filter((x) => sevs.includes(x.severity));
    if (!steps.length) continue;
    body.append(h("h2", { class: "section-title" }, title));
    for (const st of steps) {
      n += 1;
      const items = st.findings.map((i) => by[i]).filter(Boolean);
      const done = s.done.includes(st.rule);
      const box = h("input", { type: "checkbox", checked: done, "aria-label": `Done: ${st.title}`, onchange: async (e) => {
        try { Object.assign(S.scan, await post(`/api/scans/${s.id}/steps`, { rule: st.rule, done: e.target.checked })); S.md = null; body.replaceChildren(); planTab(body, S.scan); }
        catch (x) { e.target.checked = !e.target.checked; toast(x.message, true); }
      } });
      const newOnes = items.filter((f) => fresh.has(f.id)).length;
      const key = `${s.id}/${st.rule}`;
      const more = h("details", { class: "step-more", open: S.open.has(key) || (n === 1 && !done), ontoggle: (e) => { e.target.open ? S.open.add(key) : S.open.delete(key); } },
        h("summary", {}, "How to fix it"),
        h("div", { class: "k" }, "Where"), h("ul", { class: "places" }, items.slice(0, 20).map((f) => h("li", {}, h("code", {}, where(f)), " ", h("span", { class: "muted" }, f.snippet || f.message)))),
        items.length > 20 ? h("button", { class: "linklike accent", type: "button", onclick: () => { S.query = st.rule; S.hide.clear(); S.onlyNew = false; S.tab = "findings"; scanPage($("main")); } }, `All ${items.length} places`) : null,
        h("div", { class: "k" }, "Do"), h("ol", { class: "actions-list" }, st.do.map((d) => h("li", {}, rich(d)))),
        st.code ? h("div", { class: "gap" }, codeblock(st.code)) : null,
        st.ai ? h("div", { class: "callout" }, h("b", {}, `Suggestion by ${st.ai.model}`), h("span", { class: "muted" }, " · check it before you use it"), h("ul", {}, st.ai.advice.map((a) => h("li", {}, a))), st.ai.example ? codeblock(st.ai.example) : null) : null,
        st.risk ? h("div", { class: "callout warn" }, h("b", {}, "Risk: "), rich(st.risk)) : null,
        st.check.length ? [h("div", { class: "k" }, "Check"), h("ul", { class: "verify" }, st.check.map((c) => h("li", {}, rich(c))))] : null);
      body.append(h("div", { class: `card step ${done ? "done" : ""}` },
        h("div", { class: "step-head" }, h("div", { class: `step-num sev-${st.severity}` }, n),
          h("div", { class: "step-title" }, h("div", { class: "step-meta" }, sevTag(st.severity), h("span", { class: "mono muted" }, st.rule), h("span", { class: "muted" }, plural(items.length, "place")), newOnes ? h("span", { class: "tag now" }, `${newOnes} new`) : null, h("span", { class: "muted" }, `${st.iso ? `ISO 27002 ${st.iso} ${st.iso_title} · ` : ""}${st.effort}`)),
            h("h3", {}, st.title), h("p", { class: "why muted" }, rich(st.why))),
          h("label", { class: "check done-check" }, box, "Done")),
        h("div", { class: "step-body" }, more)));
    }
  }
}

function findingsTab(body, s) {
  const p = s.plan;
  if (!p.findings.length) { body.append(nothing("")); return; }
  const fresh = new Set((p.diff && p.diff.new_ids) || []);
  const list = h("div", {});
  const draw = () => {
    const q = S.query.toLowerCase();
    const hits = p.findings.filter((f) => !S.hide.has(f.severity) && (!S.onlyNew || fresh.has(f.id)) && (!q || `${f.rule} ${where(f)} ${f.message} ${f.category}`.toLowerCase().includes(q)));
    const groups = new Map();
    for (const f of hits.slice(0, 500)) groups.set(f.target, [...(groups.get(f.target) || []), f]);
    list.replaceChildren(...[...groups].map(([t, fs]) => h("div", { class: "file-group" }, h("div", { class: "file-head" }, h("span", { class: "ellipsis" }, t), h("span", { class: "n" }, plural(fs.length, "finding"))), fs.map(finding))),
      hits.length > 500 ? h("p", { class: "muted" }, `The first 500 of ${hits.length}. Filter, or download the JSON.`) : hits.length ? "" : h("div", { class: "empty" }, "Nothing matches this filter."));
  };
  const finding = (f) => {
    const detail = h("div", { class: "f-detail", hidden: true });
    const btn = h("button", { type: "button", "aria-expanded": "false", onclick: () => {
      detail.hidden = !detail.hidden; btn.setAttribute("aria-expanded", String(!detail.hidden));
      if (!detail.childNodes.length) detail.append(...(f.context ? [source(f)] : []), h("div", { class: "facts" }, h("span", {}, f.category), h("span", {}, p.steps.find((x) => x.rule === f.rule)?.title || "")));
    } }, sevTag(f.severity), h("span", { class: "lineno" }, f.line ? `L${f.line}` : ""), h("span", { class: "f-main" }, h("span", { class: "f-rule" }, f.rule), fresh.has(f.id) ? h("span", { class: "tag now" }, "new") : null, h("span", { class: "f-msg" }, f.message)));
    return h("div", { class: "finding" }, btn, detail);
  };
  const source = (f) => {
    const first = Math.max(1, f.line - 3);
    return h("div", { class: "code" }, h("table", {}, h("tbody", {}, f.context.split("\n").map((l, i) => h("tr", { class: first + i === f.line ? "hl" : null }, h("td", { class: "ln" }, first + i), h("td", {}, l))))));
  };
  body.append(h("div", { class: "summary-row" }, SEVS.map((v) => h("button", { type: "button", class: "sev-chip", "aria-pressed": String(!S.hide.has(v)), onclick: (e) => {
    S.hide.has(v) ? S.hide.delete(v) : S.hide.add(v); e.currentTarget.setAttribute("aria-pressed", String(!S.hide.has(v))); draw();
  } }, h("span", { class: "n" }, p.counts[v]), h("span", { class: "l" }, h("span", { class: `sw bg-${v}` }), v)))),
  h("div", { class: "filters" }, h("input", { type: "search", placeholder: "Search rule, file or message", "aria-label": "Search findings", value: S.query, oninput: (e) => { S.query = e.target.value; draw(); } }),
    fresh.size ? h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.onlyNew, onchange: (e) => { S.onlyNew = e.target.checked; draw(); } }), "Only new") : null), list);
  draw();
}

function gapsTab(body, s) {
  const p = s.plan;
  fill(body, h("div", { class: "card" }, h("div", { class: "card-body" }, p.gaps.length ? h("ul", { class: "notes" }, p.gaps.map((g) => h("li", {}, g))) : h("p", { class: "muted" }, "Everything this scan covers could be checked."))),
    p.notes.length ? [h("h2", { class: "section-title" }, "Notes"), h("ul", { class: "notes-list" }, p.notes.map((x) => h("li", {}, x)))] : null,
    h("p", { class: "muted small" }, "This is an automatic check, no proof of compliance. Compare with the official BIO2 text on bio-overheid.nl."));
}

async function mdTab(body, s) {
  const pre = h("pre", { class: "log full" }, "Loading…");
  body.append(pre);
  try { pre.textContent = await api(`/api/scans/${s.id}/plan.md`, { text: true }); } catch (x) { pre.textContent = x.message; }
}

// ---------------------------------------------------------------- start
async function refresh() {
  clearTimeout(timer);
  S.scans = (await api("/api/scans")).scans;
  sidebar();
  const cur = S.scan && S.scans.find((x) => x.id === S.scan.id);
  if (cur && S.scan.id === location.hash.slice(1) && running(S.scan)) {
    if (!running(cur)) await open(); else { S.scan = { ...cur, plan: null }; scanPage($("main")); }
  }
  // the schedule can start a scan while nobody clicks: keep looking, but slowly
  timer = setTimeout(() => refresh().catch(() => { timer = setTimeout(route, 15000); }), S.scans.some(running) ? 1200 : 30000);
}
async function open() {
  const id = location.hash.slice(1);
  if (!id) { S.scan = null; render(); return; }
  try { S.scan = await api(`/api/scans/${encodeURIComponent(id)}`); render(); }
  catch (x) { if (x.message !== "Log in first") { toast(x.message, true); location.hash = ""; } }
}
async function route() { try { await open(); await refresh(); } catch { /* shown by api() */ } }
async function start() {
  try { S.status = await api("/api/status"); await route(); } catch (x) { if (x.message !== "Log in first") toast(x.message, true); }
}
window.addEventListener("hashchange", () => { S.tab = "plan"; S.query = ""; S.hide.clear(); S.onlyNew = false; window.scrollTo(0, 0); route(); });
start();
