"use strict";
// Ripple web UI: plain JavaScript, no build step. Every value from the API is escaped before it is inserted.

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const STATUS_ORDER = ["newly_introduced", "exposed_by_change", "modified", "pre_existing_relevant", "resolved", "pre_existing_unrelated", "baseline"];
// Status icons, drawn inline so they render offline.
const ICON = {
  PASS: '<svg class="vicon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11"/><path d="M7 12.5l3.2 3.2L17 9" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  BLOCK: '<svg class="vicon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/></svg>',
  WARN: '<svg class="vicon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11"/><path d="M12 7v6.5" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/><circle cx="12" cy="17" r="1.3" fill="#fff"/></svg>',
};
const STATUS_TITLE = {
  newly_introduced: "Newly introduced", exposed_by_change: "Exposed by this change", modified: "Modified by this change",
  pre_existing_relevant: "Pre-existing, relevant", resolved: "Resolved by this change", pre_existing_unrelated: "Pre-existing, unrelated (legacy backlog)",
  baseline: "Findings",
};
const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const STATUS_WHY = {
  newly_introduced: "the change added it", exposed_by_change: "old code the change made reachable", modified: "the change touched it",
  pre_existing_relevant: "already there, near the change", resolved: "the change removed it", pre_existing_unrelated: "old debt: reported, not blocking",
};
const CAUSED = ["newly_introduced", "exposed_by_change", "modified"];
let scan = null;
let filter = null;
let triage = null;   // model answers and the manual-check routing for the scan on screen

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const text = await r.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  if (!r.ok) throw new Error((body && body.detail) || text || r.statusText);
  return body;
}

// ------------------------------------------------------------ navigation
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
function show(view) {
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("hidden", v.id !== `view-${view}`));
  if (view === "memory") loadMemory();
  if (view === "audit") loadAudit();
  if (view === "trends") loadTrends();
}

document.querySelectorAll("#pipe a.step").forEach((a) => a.addEventListener("click", () => {
  const t = document.querySelector(a.getAttribute("href"));
  if (t && t.tagName === "DETAILS") t.open = true;
}));

// ------------------------------------------------------------ review
let catalog = { samples: [], uploaded: [] };

async function loadRepos(select) {
  catalog = await api("/api/repos");
  const group = (label, names) => names.length ? `<optgroup label="${label}">${names.map((r) => `<option>${esc(r)}</option>`).join("")}</optgroup>` : "";
  $("#repo").innerHTML = group("Your uploads", catalog.uploaded) + group("Bundled samples", catalog.samples);
  $("#repo").value = select || catalog.uploaded[0] || (catalog.samples.includes("atlas") ? "atlas" : catalog.samples[0]) || "";
  syncInputs();
}

// Sample changes and sample scanner exports belong to the Atlas sample; they are offered only for it.
function syncInputs() {
  const repo = $("#repo").value;
  const atlas = catalog.samples.includes(repo) && repo.startsWith("atlas");
  $("#remove-repo").classList.toggle("hidden", !catalog.uploaded.includes(repo));
  $("#change-box").classList.toggle("hidden", $("#mode").value !== "diff");
  document.querySelectorAll(".seg button").forEach((b) => { const on = b.dataset.mode === $("#mode").value; b.classList.toggle("on", on); b.setAttribute("aria-checked", on); });
  const own = [...$("#patch").options].filter((o) => o.value.startsWith(`${repo}-`));          // a sample's own patches are named after it
  $("#sample-patch-label").classList.toggle("hidden", !atlas && !own.length);
  [...$("#patch").options].forEach((o) => { o.hidden = !!o.value && (atlas ? /^(polyglot|flask-ledger)-/.test(o.value) : !o.value.startsWith(`${repo}-`)); });
  $("#sarif-label").classList.toggle("hidden", !atlas);
  if ($("#patch").selectedOptions[0]?.hidden) $("#patch").value = "";
  if (!atlas) $("#sarif").value = "";
}

async function init() {
  const cat = await api("/api/demo");
  $("#patch").innerHTML += cat.patches.map((p) => `<option>${esc(p)}</option>`).join("");
  $("#sarif").innerHTML += (cat.sarif || []).map((p) => `<option>${esc(p)}</option>`).join("");
  await loadRepos();
  refreshQueueBadge();
}

$("#repo").addEventListener("change", syncInputs);
$("#mode").addEventListener("change", syncInputs);
document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => { $("#mode").value = b.dataset.mode; syncInputs(); }));
$("#patch").addEventListener("change", () => { if ($("#patch").value) $("#patch-text").value = ""; });
$("#upload-btn").addEventListener("click", () => $("#upload-file").click());
$("#upload-file").addEventListener("change", async () => {
  const file = $("#upload-file").files[0];
  if (!file) return;
  $("#run-status").textContent = `Uploading ${file.name}…`;
  try {
    const r = await fetch(`/api/repos?name=${encodeURIComponent(file.name)}`, { method: "POST", headers: { "Content-Type": "application/zip" }, body: file });
    const body = await r.json();
    if (!r.ok) throw new Error(body.detail || r.statusText);
    await loadRepos(body.name);
    $("#run-status").textContent = `Uploaded ${body.name}: ${body.files} files. Press Analyse.`;
  } catch (e) { $("#run-status").textContent = `Upload failed: ${e.message}`; }
  $("#upload-file").value = "";
});
$("#remove-repo").addEventListener("click", async () => {
  const repo = $("#repo").value;
  if (!confirm(`Remove the uploaded repository ${repo} from this server?`)) return;
  try { await api(`/api/repos/${encodeURIComponent(repo)}`, { method: "DELETE" }); await loadRepos(); $("#run-status").textContent = `Removed ${repo}.`; }
  catch (e) { $("#run-status").textContent = `Error: ${e.message}`; }
});
$("#diff-btn").addEventListener("click", () => $("#diff-file").click());
$("#diff-file").addEventListener("change", async () => {
  const file = $("#diff-file").files[0];
  if (!file) return;
  $("#patch-text").value = await file.text();
  $("#patch").value = "";
  $("#diff-file").value = "";
});

$("#try-b").addEventListener("click", () => {
  if (catalog.samples.includes("atlas")) $("#repo").value = "atlas";
  $("#mode").value = "diff"; syncInputs();
  $("#patch").value = "candidate-b.patch"; $("#patch-text").value = "";
  $("#run").click();
});
$("#run").addEventListener("click", async () => {
  const btn = $("#run");
  const diff = $("#mode").value === "diff";
  const text = diff ? $("#patch-text").value.trim() : "";
  const sample = diff ? $("#patch").value : "";
  if (diff && !text && !sample) { $("#run-status").textContent = "Paste a diff or choose a diff file first."; return; }
  btn.disabled = true;
  $("#run-status").textContent = "Analysing…";
  const body = { repo: $("#repo").value, scope: $("#scope").value, patch: text ? null : (sample || null), patch_text: text || null, sarif: $("#sarif").value || null,
    release: $("#mode").value === "release" };
  try {
    const t0 = performance.now();
    scan = await api("/api/scans", { method: "POST", body: JSON.stringify(body) });
    filter = null;
    triage = null;
    renderScan();
    $("#run-status").textContent = "";
    window.scrollTo({ top: 0 });
    runTriage();
  } catch (e) {
    $("#run-status").textContent = `Error: ${e.message}`;
  } finally {
    btn.disabled = false;
    refreshQueueBadge();
  }
});

// A unified diff with added and removed lines marked; every line is escaped first.
function diffHtml(text) {
  return String(text || "").split("\n").map((l) => {
    const cls = l.startsWith("+++") || l.startsWith("---") ? "dh" : l.startsWith("@@") ? "dh" : l.startsWith("+") ? "da" : l.startsWith("-") ? "dd" : "";
    return cls ? `<span class="${cls}">${esc(l)}</span>` : esc(l);
  }).join("\n");
}

// The facts behind a verdict, as short tokens: what the change did, who can reach it, whether request data gets there.
function whyHtml(f) {
  const e = f.exploitability, t = [];
  if (STATUS_WHY[f.change_status]) t.push(STATUS_WHY[f.change_status]);
  if (e.reachable) t.push(e.authenticated === false ? "reachable without login" : "reachable after login");
  if (e.user_controlled_input) t.push("request data reaches it");
  if (f.tools.length > 1) t.push(`confirmed by ${f.tools.length} tools`);
  return `<div class="why-line">${t.map((x) => `<span>${esc(x)}</span>`).join("")}</div>`;
}

// route → handler → … → sink, the way an attacker would walk it
function pathHtml(f) {
  const p = f.exploitability.attack_path || [];
  if (p.length < 2) return "";
  return `<div class="path">${p.map((n, i) => {
    const entry = i === 0, sink = /\[sink\]/.test(n), open = entry && /NO AUTH|no auth/i.test(n);
    return `${i ? '<svg class="arrow" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>' : ""}<span class="node ${entry ? "entry" : ""} ${open ? "open" : ""} ${sink ? "sink" : ""}">${esc(n.replace(" [sink]", ""))}</span>`;
  }).join("")}</div>`;
}

function sevBadge(f) {
  const s = f.severity;
  const score = s.cvss_score != null && s.level !== "info" ? ` <span class="score">${s.cvss_score.toFixed(1)}</span>` : "";
  return `<span class="sev ${esc(s.level)}">${esc(s.level)}${score}</span>`;
}

function renderScan() {
  $("#empty").classList.add("hidden");
  $("#result").classList.remove("hidden");
  renderVerdict();
  const a = scan.attack_surface;
  if (a) {
    const rows = [["Routes added", a.routes_added], ["Routes removed", a.routes_removed], ["Auth changes", a.auth_changes], ["API contract changes", a.contract_changes],
      ["Newly reachable sinks", a.newly_reachable_sinks], ["Exposure changes", a.exposure_changes], ["Dependency changes", a.dependency_changes]].filter((r) => r[1].length);
    $("#surface").innerHTML = `<details class="surface"><summary><span class="k">Attack surface</span> ${esc(a.verdict)}</summary>` +
      rows.map(([k, v]) => `<h4>${esc(k)}</h4><ul class="list">${v.map((x) => `<li class="mono">${esc(x)}</li>`).join("")}</ul>`).join("") + "</details>";
  } else {
    $("#surface").innerHTML = "";
  }
  const inv = scan.invalidated_decisions || [];
  $("#drift").innerHTML = (inv.length
    ? inv.map((d) => `<div class="drift-item ${esc(d.effect)}"><b>${esc(d.decision_id)}</b> on <code>${esc(d.anchor)}</code>: ${d.effect === "suspended" ? "<span class='bad'>suspended</span>" : "<span class='ok'>still valid</span>"}<div class="small">${esc(d.failing_assumption || d.detail)}</div></div>`).join("")
    : `<p class="muted small">None depend on this code.</p>`);

  const counts = {};
  scan.findings.forEach((f) => { counts[f.change_status] = (counts[f.change_status] || 0) + 1; });
  const single = Object.keys(counts).length < 2;
  $("#status-filter").innerHTML = single ? "" : `<button class="chip ${filter ? "" : "on"}" data-s="">All<span class="c">${scan.findings.length}</span></button>` +
    STATUS_ORDER.filter((s) => counts[s]).map((s) => `<button class="chip ${filter === s ? "on" : ""}" data-s="${s}">${esc(STATUS_TITLE[s].split(" (")[0])}<span class="c">${counts[s]}</span></button>`).join("");
  document.querySelectorAll("#status-filter .chip").forEach((c) => c.addEventListener("click", () => { filter = c.dataset.s || null; renderScan(); }));

  let html = "";
  for (const st of STATUS_ORDER) {
    if (filter && filter !== st) continue;
    const fs = scan.findings.filter((f) => f.change_status === st)
      .sort((x, y) => (x.actionability.verdict === "likely_non_actionable") - (y.actionability.verdict === "likely_non_actionable") || SEV[x.severity.level] - SEV[y.severity.level]);
    if (!fs.length) continue;
    const fold = !single && !filter && st === "pre_existing_unrelated";
    if (fold) html += `<details class="legacy"><summary class="group-title">`;
    else if (!single) html += `<div class="group-title">${esc(STATUS_TITLE[st])} <span class="c">${fs.length}</span>${STATUS_WHY[st] ? `<span class="why">${esc(STATUS_WHY[st])}</span>` : ""}${fold ? "</summary>" : "</div>"}`;
    html += `<table><thead><tr><th style="width:120px">Severity</th><th>Finding</th><th style="width:30%">Location</th><th style="width:70px">Priority</th></tr></thead><tbody>`;
    for (const f of fs) {
      const na = f.actionability.verdict === "likely_non_actionable";
      const tags = [na ? ["", "likely non-actionable"] : null, f.actionability.verdict === "needs_context" ? ["ask", "needs an answer"] : null,
        f.memory_matches.length ? ["mem", `memory ${f.memory_matches[0].decision_id}: ${f.memory_matches[0].applicability.replace(/_/g, " ")}`] : null,
        f.tools.length > 1 ? ["", `confirmed by ${f.tools.join(" + ")}`] : null].filter(Boolean);
      const cause = f.caused_by.length ? `<div class="cause">Caused by <code>${esc(f.caused_by[0].file.split("/").pop())}:${f.caused_by[0].line}</code></div>` : "";
      html += `<tr class="finding ${na ? "na" : ""}" data-id="${esc(f.id)}" tabindex="0"><td title="${esc(f.severity.cvss_vector || "")}">${sevBadge(f)}</td>
        <td><span class="ftitle">${esc(f.vuln_type)}</span><div class="fmsg">${esc(f.message)}</div>${cause}
        ${tags.length ? `<div class="tags">${tags.map(([c, t]) => `<span class="tag ${c}">${esc(t)}</span>`).join("")}</div>` : ""}</td>
        <td class="mono small">${esc(f.location.file)}:${f.location.start_line}<div class="muted">${esc(f.location.symbol || "")}</div></td><td>${esc(f.priority)}</td></tr>`;
    }
    html += "</tbody></table>" + (fold ? "</details>" : "");
  }
  $("#findings").innerHTML = html || `<p class="muted">No findings.</p>`;
  document.querySelectorAll("tr.finding").forEach((r) => {
    r.addEventListener("click", () => openFinding(r.dataset.id));
    r.addEventListener("keydown", (e) => { if (e.key === "Enter") openFinding(r.dataset.id); });
  });

  $("#compare-card").classList.toggle("hidden", scan.mode !== "diff");
  $("#compare").innerHTML = "";
  const st = scan.context_stats;
  $("#ctx-stats").textContent = st ? `${st.files_in_scope} of ${st.files_total} files, ${st.loc_in_scope} of ${st.loc_total} lines, ${st.items} items, ${st.pruned} pruned` : "";
  $("#context").innerHTML = scan.context_items.length
    ? `<table><thead><tr><th>Kind</th><th>Where</th><th>Why</th></tr></thead><tbody>${scan.context_items.map((c) =>
      `<tr><td><span class="status">${esc(c.kind)}</span>${c.used_by_findings.length ? ` <span class="tag" title="used as evidence">used</span>` : ""}</td>
       <td class="mono small">${esc(c.file)}:${c.start_line}${c.symbol ? `<div class="muted">${esc(c.symbol)}</div>` : ""}</td><td class="small">${esc(c.rationale)}</td></tr>`).join("")}</tbody></table>` +
      (scan.pruned.length ? `<details><summary class="muted small">${scan.pruned.length} candidate(s) pruned, with reasons</summary><ul class="list small">${scan.pruned.map((p) => `<li><code>${esc(p.file)}</code> ${esc(p.symbol || "")}: ${esc(p.reason)}</li>`).join("")}</ul></details>` : "")
    : `<p class="muted small">Whole repository: every file in scope.</p>`;

  $("#exports").innerHTML = [["md", "PR comment (Markdown)"], ["sarif", "SARIF 2.1.0"], ["assessment", "Assessment worksheets"], ["json", "JSON"]]
    .map(([f, l]) => `<a href="/api/scans/${encodeURIComponent(scan.scan_id)}/report?format=${f}" target="_blank" rel="noopener"><button class="small">${esc(l)}</button></a>`).join("");
  const c = scan.coverage;
  const na = Object.entries(c.not_analysed || {});
  $("#coverage").innerHTML = `<div class="facts"><div><b>${c.files_analysed}/${c.files_total}</b><span>files analysed</span></div>
    <div><b>${c.routes}</b><span>routes, ${c.routes_with_auth} with authentication</span></div>
    <div><b>${c.edges_resolved}</b><span>calls resolved, ${c.edges_unresolved} not resolved</span></div>
    <div><b>${na.reduce((n, [, v]) => n + v, 0)}</b><span>files no rule can read${na.length ? ": " + esc(na.map(([k, v]) => `${k} ${v}`).join(", ")) : ""}</span></div></div>
    <p class="small muted">Rule packs: ${esc(c.packs_matched.join(", ") || "generic")}</p>`;
  const by = (test) => scan.findings.filter(test).length;
  const both = by((f) => f.tools.length > 1), rippleOnly = by((f) => f.tools.length === 1 && f.tools[0] === "ripple"), otherOnly = by((f) => !f.tools.includes("ripple"));
  $("#detect").innerHTML = `<table><thead><tr><th>Detector</th><th>This run</th></tr></thead><tbody>${Object.entries(c.scanners).map(([k, v]) =>
    `<tr><td>${esc(k)}</td><td class="small">${esc(v)}</td></tr>`).join("")}</tbody></table>
    <p class="small">${scan.findings.length} findings after merging. ${both} confirmed by 2+ detectors, ${rippleOnly} Ripple only, ${otherOnly} other only.
    ${c.scanner_errors.length ? `<span class="bad">${c.scanner_errors.length} detector error(s): ${esc(c.scanner_errors.join("; "))}</span>` : ""}</p>`;
  $("#summary").innerHTML = reviewSummaryHtml(scan.review_summary);
  renderPipe();
  renderTriage();
}

// The answer first, in words a reviewer or a manager can act on; the evidence follows below.
function renderVerdict() {
  const g = scan.gate, diff = scan.mode === "diff";
  const byId = Object.fromEntries(scan.findings.map((f) => [f.id, f]));
  const blockers = g.blocking.map((b) => byId[b.split(" ")[0]]).filter(Boolean);
  const caused = scan.findings.filter((f) => CAUSED.includes(f.change_status));
  const serious = (f) => ["critical", "high"].includes(f.severity.level) && f.actionability.verdict === "actionable";
  let sentence;
  const nb = blockers.length, pl = nb === 1 ? "problem" : "problems";
  if (g.verdict === "BLOCK") sentence = diff ? `Blocked: this change adds ${nb} critical or high ${pl}.` : `Not releasable: ${nb} critical or high ${pl} still in the build.`;
  else if (g.verdict === "PASS") sentence = diff ? "Safe to merge: this change adds no critical or high problem." : release ? "Releasable: no critical or high problem left in the build." : "No critical or high problem in the analysed files.";
  else if (diff) sentence = caused.some(serious) ? "Review before merging: the gate is not blocking yet (rollout mode)." : "Review before merging: nothing blocks, but some findings need a person.";
  else { const n = scan.findings.filter(serious).length; sentence = n ? `${n} critical or high finding${n > 1 ? "s" : ""} to review in this repository.` : "Nothing blocks; some findings need a person."; }
  const release = !diff && g.reasons.some((r) => r.startsWith("Release gate"));
  const meta = [`<b>${esc(scan.repo)}</b>`, diff ? `change <b>${esc(scan.patch)}</b>` : release ? "<b>release gate</b>, whole build" : "whole repository", `${Math.round(scan.duration_ms)} ms`].map((x) => `<span>${x}</span>`).join("");
  const shown = new Set(blockers.map((f) => f.id));
  const reasons = g.reasons.filter((r) => !/change-related critical\/high finding|critical\/high finding\(s\) in the build|^Release gate/.test(r));
  $("#gate").innerHTML = `<div class="verdict-meta">${meta}</div>
    <div class="verdict-line ${esc(g.verdict)}">${ICON[g.verdict] || ""}<div><p class="verdict-sentence">${esc(sentence)}</p></div></div>
    ${blockers.length ? `<ul class="blockers">${blockers.map((f) => `<li data-id="${esc(f.id)}" tabindex="0">${sevBadge(f)}<span><b>${esc(f.vuln_type)}</b>${f.change_status === "baseline" ? ' <span class="muted small">already in the build</span>' : ""}</span><span class="where">${esc(f.location.file.split("/").pop())}:${f.location.start_line}</span>${whyHtml(f)}${pathHtml(f)}</li>`).join("")}</ul>` : ""}
    ${reasons.filter((r) => /NOT analysed|scanner error/.test(r)).map((r) => `<p class="bad small">${esc(r.split(". ")[0])}</p>`).join("")}
    ${g.blocking.filter((b) => !shown.has(b.split(" ")[0])).map((b) => `<p class="bad small">${esc(b)}</p>`).join("")}`;
  $("#gate").querySelectorAll(".blockers li").forEach((li) => {
    li.addEventListener("click", () => openFinding(li.dataset.id));
    li.addEventListener("keydown", (e) => { if (e.key === "Enter") openFinding(li.dataset.id); });
  });
  const st = scan.context_stats;
  const count = (test) => scan.findings.filter(test).length;
  const facts = diff ? [
    [caused.length, "caused by this change"],
    [count((f) => f.change_status === "resolved"), "resolved by this change"],
    [count((f) => ["pre_existing_unrelated", "pre_existing_relevant"].includes(f.change_status)), "older findings, not blocking"],
    [st ? `${st.files_in_scope}/${st.files_total}` : "–", "files of context read"],
  ] : [
    [scan.findings.length, "findings"],
    [count(serious), "actionable critical or high"],
    [count((f) => f.actionability.verdict === "needs_context"), "need an answer from a person"],
    [count((f) => f.actionability.verdict === "likely_non_actionable"), "explained as non-actionable"],
  ];
  $("#summary-top").innerHTML = facts.map(([v, k]) => `<div><div class="big">${esc(v)}</div><div class="k">${esc(k)}</div></div>`).join("");
}

// The pipeline of the architecture, with what each stage did on this run.
function renderPipe() {
  const c = scan.coverage, st = scan.context_stats, g = scan.gate;
  const caused = scan.findings.filter((f) => ["newly_introduced", "exposed_by_change", "modified"].includes(f.change_status)).length;
  const model = !triage ? "checking…" : triage.enabled ? `model asked about ${triage.asked}` : "no model configured";
  const manual = !triage ? "" : `, ${triage.manual_check} for a person`;
  const steps = [
    ["done", `${c.files_total} files, ${c.routes} routes`],
    ["done", st ? `${st.files_in_scope} of ${st.files_total} files read, ${st.pruned} pruned` : `all ${c.files_analysed} files`],
    ["done", `${scan.findings.length} findings from ${Object.keys(c.scanners).length} detector(s)`],
    [g.verdict === "BLOCK" ? "alert" : g.verdict === "PASS" ? "good" : "done", scan.mode === "diff" ? `${caused} caused, gate ${g.verdict}` : `gate ${g.verdict}`],
    [triage && triage.manual_check ? "alert" : triage && triage.triage.length ? "done" : "off", model + manual],
    ["", "verified fix, decision, report"],
  ];
  document.querySelectorAll("#pipe .step").forEach((el, i) => {
    el.classList.remove("done", "alert", "good", "off");
    if (steps[i][0]) el.classList.add(steps[i][0]);
    el.querySelector("small").textContent = steps[i][1];
  });
}

// The model is asked only about findings the detectors could not settle. The CVSS score then decides who needs a person.
function renderTriage() {
  const out = $("#triage");
  if (!triage) { out.innerHTML = `<p class="muted">Checking…</p>`; $("#model-hint").textContent = ""; return; }
  $("#model-hint").textContent = triage.triage.length ? `${triage.manual_check} for a person, ${triage.settled} settled by the detectors` : `all ${triage.settled} settled by the detectors`;
  const rule = `<p class="small muted">Model asked only when detectors disagree. CVSS ≥ 4.0 always goes to a person. Advisory only.</p>`;
  if (!triage.triage.length) { out.innerHTML = `<p><b>All ${triage.settled} findings were settled by the detectors.</b> The model was not asked and nothing waits for a manual check.</p>` + rule; return; }
  out.innerHTML = `<p class="small">${triage.enabled ? `Model <b>${esc(triage.model)}</b> asked about ${triage.asked}` : "No model configured"}.</p>
    <table><thead><tr><th>Finding</th><th>Why unsettled</th><th>CVSS</th><th>Model</th><th>Route</th></tr></thead><tbody>${triage.triage.map((x) =>
    `<tr class="finding" data-id="${esc(x.finding_id)}"><td><b>${esc(x.vuln_type)}</b><div class="mono small">${esc(x.where)}</div></td><td class="small">${esc(x.why)}</td>
     <td>${x.cvss != null ? x.cvss.toFixed(1) : "–"}<div class="small muted">${esc(x.severity || "")}</div></td>
     <td class="small">${x.assessment ? `<b>${esc(x.assessment.replace(/_/g, " "))}</b>. ${esc(x.reasoning || "")} <i>${esc(x.question_for_owner || "")}</i>` : `<span class="muted">${triage.enabled ? "no usable answer" : "not asked"}</span>`}</td>
     <td><span class="route ${esc(x.route)}" title="${esc(x.route_reason)}">${x.route === "manual_check" ? "person" : "no check"}</span></td></tr>`).join("")}</tbody></table>` + rule;
  out.querySelectorAll("tr.finding").forEach((r) => r.addEventListener("click", () => openFinding(r.dataset.id)));
}

async function runTriage() {
  if (!scan) return;
  const id = scan.scan_id;
  triage = null;
  renderPipe(); renderTriage();
  try {
    const r = await api(`/api/scans/${encodeURIComponent(id)}/model-review`, { method: "POST" });
    if (scan && scan.scan_id === id) { triage = r; renderPipe(); renderTriage(); }
  } catch (e) { $("#triage").innerHTML = `<p class="bad">${esc(e.message)}</p>`; }
}

function openFinding(id) {
  const f = scan.findings.find((x) => x.id === id);
  if (!f) return;
  const ex = f.exploitability;
  $("#drawer-body").innerHTML = `
    <h2 id="drawer-title">${sevBadge(f)} ${esc(f.vuln_type)} <span class="muted small">${esc(f.id)}</span></h2>
    <p>${esc(f.message)}</p>
    <p><span class="status ${esc(f.change_status)}">${esc(STATUS_TITLE[f.change_status] || f.change_status)}</span> ${esc(f.change_rationale || "")}</p>
    ${f.caused_by.length ? `<h4>Caused by (changed lines)</h4><ul class="list">${f.caused_by.map((c) => `<li><code>${esc(c.file)}:${c.line}</code> ${esc(c.fact)}</li>`).join("")}</ul>` : ""}
    ${f.actionability.confirmation_question ? `<h4>Engineer confirmation needed</h4><p class="question">${esc(f.actionability.confirmation_question)}</p>` : ""}
    ${pathHtml(f) ? `<h4>Attack path</h4>${pathHtml(f)}` : ""}
    <h4>Remediation</h4><p>${esc(f.remediation.summary)} ${f.remediation.standard_ref ? `<span class="muted">(${esc(f.remediation.standard_ref)})</span>` : ""}</p>
    ${f.change_status !== "resolved" ? `<div class="actions"><button id="fix" class="primary">Propose fix and verify</button> <span class="muted small">rescan, repo tests, regression test</span></div>` : ""}
    <div id="fix-out"></div>
    <h4>Evidence (facts)</h4>
    ${f.evidence.map((e) => `<div class="ev"><div class="k">${esc(e.kind)}<span class="loc">${esc(e.file || "")}${e.line ? ":" + e.line : ""}</span></div>${esc(e.detail)}${e.code ? `<div class="mono small muted">${esc(e.code)}</div>` : ""}</div>`).join("")}
    <pre>${esc(f.snippet)}</pre>
    ${f.memory_matches.length ? `<h4>Decision memory</h4>${f.memory_matches.map((m) => `<div class="ev"><div class="k">${esc(m.decision_id)} ${esc(m.disposition)}, similarity ${m.similarity}</div><b>${esc(m.applicability)}</b>: ${esc(m.reasons.join("; "))}<div class="small muted">${esc(m.rationale)}</div>
        ${m.applicability.startsWith("likely_applicable") ? `<button class="small confirm" data-d="${esc(m.decision_id)}">Confirm it applies…</button>` : ""}</div>`).join("")}` : ""}
    ${f.precedents.length ? `<h4>Precedents</h4>${f.precedents.map((p) => `<div class="ev"><div class="k">${esc(p.id)} ${esc(p.system)}, ${esc(p.disposition)}${p.verified ? ", verified" : ""}</div>${esc(p.fix_summary || p.summary)}<div class="small muted">${esc(p.note || "")}</div></div>`).join("")}` : ""}
    <details class="classif"><summary><h4 style="display:inline">Classification (inference)</h4></summary>
    <div class="kv">
      <div>Standard mapping</div><div>${esc([f.cwe, f.owasp_2025, ...f.compliance].filter(Boolean).join(", "))}</div>
      <div>Severity</div><div>${esc(f.severity.level)} ${f.severity.cvss_score != null ? f.severity.cvss_score.toFixed(1) : ""} <span class="mono small">${esc(f.severity.cvss_vector || "")}</span><div class="small muted">${esc(f.severity.rationale.join("; "))}</div></div>
      <div>Confidence</div><div>${esc(f.confidence.level)} (${f.confidence.score.toFixed(2)})<div class="small muted">${f.confidence.factors.map((x) => `${esc(x.name)} ${x.delta >= 0 ? "+" : ""}${x.delta.toFixed(2)}: ${esc(x.evidence)}`).join("<br>")}</div></div>
      <div>Actionability</div><div>${esc(f.actionability.verdict)}, disposition ${esc(f.disposition)}<div class="small muted">${esc(f.actionability.reasons.join("; "))}</div></div>
      <div>Reachable from</div><div>${ex.entry_points.length ? esc(ex.entry_points.join(", ")) + ` (${ex.authenticated === true ? "authenticated" : ex.authenticated === false ? "unauthenticated" : "auth unknown"})` : "no known entry point"}</div>
      <div>Priority / due</div><div>${esc(f.priority)} ${f.sla_due ? "due " + esc(f.sla_due) : ""}</div>
      <div>Tools</div><div>${esc(f.tools.join(", "))}</div>
    </div></details>
    ${f.change_status !== "resolved" ? `<h4>Record a decision</h4>
    <div class="form">
      <label for="d-disp">Disposition</label><select id="d-disp"><option>false_positive</option><option>accepted_risk</option><option>mitigated_by_control</option><option>needs_context</option><option>true_positive</option></select>
      <label for="d-why">Rationale</label><textarea id="d-why" placeholder="Why: the facts a later reviewer must re-check"></textarea>
      <label for="d-type">Assumption check</label><select id="d-type"><option value="manual">manual (engineer re-confirms)</option><option value="only_called_via">only_called_via</option><option value="value_from_allowlist">value_from_allowlist</option><option value="no_network_io">no_network_io</option><option value="route_has_auth">route_has_auth</option></select>
      <label for="d-params">Check parameters</label><input id="d-params" placeholder='JSON, e.g. {"function":"DocumentStore.read_by_name","callers":["DocumentService.read"]}'>
      <label for="d-ev">Supporting evidence</label><div><select id="d-ev-type"><option>ticket</option><option>link</option><option>test</option><option value="control_id">control id</option><option>comment</option></select> <input id="d-ev" placeholder="optional, e.g. SEC-1042"></div>
      <label for="d-days">Valid for (days)</label><input id="d-days" type="number" value="90" min="1" max="90">
      <label for="d-actor">Your name</label><input id="d-actor" placeholder="e.g. alice.appsec">
      <span></span><div><button id="d-save">Record decision</button> <span id="d-out" class="small"></span></div>
    </div>` : ""}`;
  document.querySelector(".drawer-inner").className = `drawer-inner ${f.severity.level}`;
  $("#drawer").classList.remove("hidden");
  const fixBtn = $("#fix");
  if (fixBtn) fixBtn.addEventListener("click", () => runFix(f, fixBtn));
  const save = $("#d-save");
  if (save) save.addEventListener("click", () => saveDecision(f));
  document.querySelectorAll(".confirm").forEach((b) => b.addEventListener("click", () => confirmReuse(f, b.dataset.d)));
}

async function runFix(f, btn) {
  btn.disabled = true;
  $("#fix-out").innerHTML = `<p class="muted">Verifying on a copy… (5–15 s)</p>`;
  try {
    const r = await api(`/api/scans/${encodeURIComponent(scan.scan_id)}/findings/${encodeURIComponent(f.id)}/fix`, { method: "POST", body: JSON.stringify({ verify: true }) });
    if (!r.template) { $("#fix-out").innerHTML = `<p>${esc(r.message)}</p>`; return; }
    const v = r.verification;
    $("#fix-out").innerHTML = `<div class="verify ${esc(v.verdict)}"><b>${esc(v.verdict)}</b><ul class="list small">${v.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul></div>
      <h4>Patch</h4><pre>${diffHtml(r.patch)}</pre>${r.regression_test ? `<h4>Generated regression test <span class="loc">${esc(r.regression_path)}</span></h4><pre>${esc(r.regression_test)}</pre>` : ""}`;
  } catch (e) {
    $("#fix-out").innerHTML = `<p class="bad">${esc(e.message)}</p>`;
  } finally { btn.disabled = false; }
}

async function saveDecision(f) {
  const type = $("#d-type").value;
  let params = {};
  try { params = $("#d-params").value.trim() ? JSON.parse($("#d-params").value) : {}; } catch { $("#d-out").textContent = "Check parameters must be JSON."; return; }
  const body = { scan_id: scan.scan_id, finding_id: f.id, disposition: $("#d-disp").value, rationale: $("#d-why").value, actor: $("#d-actor").value,
    valid_days: Number($("#d-days").value), assumptions: [{ type, params, description: type === "manual" ? "engineer-confirmed condition" : `${type} ${JSON.stringify(params)}` }],
    evidence: $("#d-ev").value.trim() ? [{ type: $("#d-ev-type").value, value: $("#d-ev").value.trim() }] : [] };
  try {
    const d = await api("/api/decisions", { method: "POST", body: JSON.stringify(body) });
    $("#d-out").innerHTML = `<span class="ok">${esc(d.decision_id)} recorded (${esc(d.status)})</span>${d.status === "pending_approval" ? ", needs a second approver" : ""}`;
    refreshQueueBadge();
  } catch (e) { $("#d-out").innerHTML = `<span class="bad">${esc(e.message)}</span>`; }
}

async function confirmReuse(f, decisionId) {
  const actor = prompt(`Confirm ${decisionId} applies to ${f.id}. Your name:`);
  if (!actor) return;
  const comment = prompt("Why does it apply here? (required)");
  if (!comment) return;
  try {
    const d = await api(`/api/decisions/${encodeURIComponent(decisionId)}/confirm`, { method: "POST", body: JSON.stringify({ scan_id: scan.scan_id, finding_id: f.id, actor, comment }) });
    alert(`${d.decision_id} recorded, linked to ${decisionId}.`);
  } catch (e) { alert(e.message); }
}

$("#drawer-close").addEventListener("click", () => $("#drawer").classList.add("hidden"));
$("#drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") $("#drawer").classList.add("hidden"); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#drawer").classList.add("hidden"); });

// ------------------------------------------------------------ memory
async function refreshQueueBadge() {
  try {
    const q = await api("/api/review-queue");
    $("#queue-badge").textContent = q.length;
    $("#queue-badge").classList.toggle("hidden", !q.length);
  } catch { /* the badge is optional */ }
}

function decisionRow(d, actions) {
  const checks = d.assumptions.map((a) => `<span class="check">${esc(a.check?.type || "manual")}</span>`).join("");
  const evidence = (d.evidence || []).map((e) => `${esc(e.type.replace("_", " "))} ${esc(e.value)}`).join("; ");
  const four = d.approver && d.approver !== d.author;
  return `<tr><td><span class="did">${esc(d.decision_id)}</span><div class="muted small">${esc(d.kind)} v${d.version}</div></td>
    <td><span class="status d-${esc(d.status)}">${esc(String(d.status).replace(/_/g, " "))}</span>${d.status_reason && !/^approved by/.test(d.status_reason) ? `<div class="small muted">${esc(d.status_reason)}</div>` : ""}</td>
    <td>${esc(String(d.disposition).replace(/_/g, " "))}${d.fix ? `<div class="small ${d.fix.verified ? "ok" : ""}">fix ${esc(d.fix.outcome || "")}</div>` : ""}</td>
    <td class="small">${esc(d.rationale)}${checks ? `<div class="checks">${checks}</div>` : ""}${evidence ? `<div class="muted">${evidence}</div>` : ""}</td>
    <td class="small">${esc(d.author)}<div class="eyes ${four ? "" : "no"}">${four ? `approved by ${esc(d.approver)}` : "no second approver"}</div><div class="muted">${d.valid_until ? "until " + esc(String(d.valid_until).slice(0, 10)) : ""}</div></td>
    <td>${actions ? actions(d) : ""}</td></tr>`;
}
const head = `<table><thead><tr><th style="width:90px">ID</th><th style="width:150px">Status</th><th style="width:150px">Decision</th><th>Why, and what is re-checked</th><th style="width:190px">Owner and approver</th><th></th></tr></thead><tbody>`;

async function loadMemory() {
  const [ds, q] = await Promise.all([api("/api/decisions"), api("/api/review-queue")]);
  $("#queue").innerHTML = q.length ? head + q.map((d) => decisionRow(d, (x) => x.status === "pending_approval" ? `<button class="small approve" data-d="${esc(x.decision_id)}">Approve</button>` : "")).join("") + "</tbody></table>"
    : `<p class="muted">Nothing waiting. Suspended, expired and unapproved decisions appear here.</p>`;
  const own = ds.filter((d) => d.kind === "decision"), prec = ds.filter((d) => d.kind === "precedent");
  $("#seed").classList.toggle("hidden", ["D1", "D2", "D3", "D4", "D5"].every((id) => ds.some((d) => d.decision_id === id)));
  const n = (st) => own.filter((d) => d.status === st).length;
  const tile = (v, k, c = "") => `<div class="tile ${c}"><b>${v}</b><span>${esc(k)}</span></div>`;
  $("#mem-stats").innerHTML = tile(n("active"), "active", "good") + tile(q.length, "waiting for review", q.length ? "warn" : "") +
    tile(n("suspended"), "suspended by code drift", n("suspended") ? "bad" : "") + tile(own.filter((d) => d.fix).length, "fixes remembered") + tile(prec.length, "precedents from other systems");
  $("#decisions").innerHTML = (own.length ? head + own.map((d) => decisionRow(d)).join("") + "</tbody></table>" : `<p class="muted">No decisions yet.</p>`) +
    (prec.length ? `<details class="legacy"><summary class="group-title">Precedents from other systems <span class="c">${prec.length}</span><span class="why">shown as context, never applied</span></summary>` + head + prec.map((d) => decisionRow(d)).join("") + "</tbody></table></details>" : "");
  document.querySelectorAll(".approve").forEach((b) => b.addEventListener("click", async () => {
    const actor = prompt(`Approve ${b.dataset.d}. Your name (must differ from the author):`);
    if (!actor) return;
    try { await api(`/api/decisions/${encodeURIComponent(b.dataset.d)}/approve`, { method: "POST", body: JSON.stringify({ actor }) }); loadMemory(); refreshQueueBadge(); }
    catch (e) { alert(e.message); }
  }));
}

$("#seed").addEventListener("click", async () => {
  const b = $("#seed");
  b.disabled = true; b.textContent = "Loading… (about 10 s)";
  try { await api("/api/demo/seed", { method: "POST" }); await loadMemory(); refreshQueueBadge(); }
  catch (e) { alert(e.message); }
  finally { b.disabled = false; b.textContent = "Load the sample decisions for Atlas"; }
});

// ------------------------------------------------------------ trends
const when = (iso) => String(iso || "").replace("T", " ").slice(0, 16);
async function loadTrends() {
  const sel = $("#trend-repo");
  const t = await api(`/api/trends${sel.value ? `?repo=${encodeURIComponent(sel.value)}` : ""}`);
  const keep = sel.value;
  sel.innerHTML = `<option value="">all</option>` + t.repos.map((r) => `<option>${esc(r)}</option>`).join("");
  sel.value = keep;
  const x = t.totals;
  const tile = (n, label) => `<div class="tile"><b>${esc(n)}</b><span>${esc(label)}</span></div>`;
  $("#trend-tiles").innerHTML = tile(x.scans, "scans saved") + tile(x.changes, "changes checked") + tile(x.changes_blocked, "changes blocked") +
    tile(x.critical_high_stopped, "critical or high findings stopped before merge") + tile(x.findings_resolved_by_changes, "findings resolved by changes") +
    tile(x.median_scan_ms == null ? "n/a" : `${x.median_scan_ms} ms`, "median scan time");
  const none = `<p class="muted">No scans of this kind yet.</p>`;
  const sev = (s) => Object.entries(s).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(", ") || "none";
  // One bar per full scan, oldest first. One measure, one colour; the table under it carries every number.
  const fs = t.full_scans.slice(-30), top = Math.max(1, ...fs.map((s) => s.critical_high));
  const Wc = 760, H = 150, T = 22, L = 34, B = 24, step = Math.min(44, (Wc - L - 8) / Math.max(fs.length, 1)), bw = Math.min(26, step * 0.62);
  const y = (v) => T + (H - T) * (1 - v / top);
  const grid = [0, Math.round(top / 2), top].filter((v, k, a) => a.indexOf(v) === k);
  $("#trend-open").innerHTML = fs.length ? `<svg class="chart" role="img" aria-label="Open critical and high findings per full scan" viewBox="0 0 ${Wc} ${H + B}" width="100%" style="max-width:${Wc}px">
      ${grid.map((v) => `<line x1="${L}" x2="${L + step * fs.length + 8}" y1="${y(v)}" y2="${y(v)}" class="${v ? "gridline" : "axis"}"/><text x="${L - 8}" y="${y(v) + 4}" class="tick" text-anchor="end">${v}</text>`).join("")}
      ${fs.map((s, i) => { const cx = L + step * i + step / 2, top_ = y(s.critical_high); return `<g><title>${esc(`${when(s.started_at)}, ${s.repo}, ${sev(s.by_severity)}, gate ${s.gate}`)}</title>
        <rect x="${cx - step / 2}" y="0" width="${step}" height="${H}" fill="transparent"/><rect x="${cx - bw / 2}" y="${top_}" width="${bw}" height="${Math.max(0, H - top_)}" rx="3" class="bar"/>
        <text x="${cx}" y="${top_ - 6}" class="tick val" text-anchor="middle">${s.critical_high}</text></g>`; }).join("")}
      <text x="${L + step / 2}" y="${H + 17}" class="tick" text-anchor="${fs.length > 1 ? "start" : "middle"}">${esc(when(fs[0].started_at).slice(5))}</text>
      ${fs.length > 1 ? `<text x="${L + step * (fs.length - 0.5)}" y="${H + 17}" class="tick" text-anchor="end">${esc(when(fs[fs.length - 1].started_at).slice(5))}</text>` : ""}
    </svg>
    <table><thead><tr><th>When (UTC)</th><th>Repository</th><th>Open findings</th><th>By severity</th><th>Gate</th></tr></thead><tbody>${fs.slice().reverse().map((s) =>
      `<tr><td class="small mono nowrap">${esc(when(s.started_at))}</td><td>${esc(s.repo)}</td><td>${s.open}</td><td class="small">${esc(sev(s.by_severity))}</td><td><b class="gate-${esc(String(s.gate).toLowerCase())}">${esc(s.gate)}</b></td></tr>`).join("")}</tbody></table>` : none;
  $("#trend-changes").innerHTML = t.changes.length ? `<table><thead><tr><th>When (UTC)</th><th>Repository</th><th>Change</th><th>Gate</th><th>Caused by the change</th><th>Critical or high</th><th>Resolved</th><th>Decisions suspended</th></tr></thead><tbody>${t.changes.slice().reverse().map((c) =>
    `<tr><td class="small mono nowrap">${esc(when(c.started_at))}</td><td>${esc(c.repo)}</td><td>${esc(c.change || "")}</td><td><b class="gate-${esc(String(c.gate).toLowerCase())}">${esc(c.gate)}</b></td><td>${c.caused}</td><td>${c.caused_critical_high}</td><td>${c.resolved}</td><td>${c.decisions_suspended}</td></tr>`).join("")}</tbody></table>` : none;
  const tm = Math.max(1, ...t.types.map((y) => y.count));
  $("#trend-types").innerHTML = t.types.length ? t.types.map((y) => `<div class="hbar" title="${esc(`${y.vuln_type}: ${y.count}`)}"><span class="hbar-label">${esc(y.vuln_type)}</span><span class="hbar-track"><span class="hbar-fill" style="width:${(y.count / tm) * 100}%"></span></span><b>${y.count}</b></div>`).join("") : none;
}
$("#trend-repo").addEventListener("change", loadTrends);

// ------------------------------------------------------------ audit
async function loadAudit() {
  const [a, s] = await Promise.all([api("/api/audit"), api("/api/scans")]);
  const chain = (n, c) => `<div class="tile ${c.ok ? "good" : "bad"}"><b>${c.ok ? "Intact" : "Broken"}</b><span>${esc(n)}: ${esc(c.detail.replace(", chain intact", ""))}</span></div>`;
  $("#chains").innerHTML = chain("decision chain", a.decisions_chain) + chain("audit chain", a.audit_chain) +
    `<div class="tile"><b>${s.length}</b><span>scans saved</span></div><div class="tile"><b>${s.filter((x) => x.gate === "BLOCK").length}</b><span>blocked</span></div>`;
  $("#scans").innerHTML = s.length ? `<table><thead><tr><th>Scan</th><th>Mode</th><th>Change</th><th>Gate</th><th>Findings</th><th>Time</th></tr></thead><tbody>${s.slice(0, 8).map((x) =>
    `<tr><td class="mono">${esc(x.scan_id)}</td><td>${esc(x.mode)}</td><td>${esc(x.patch || x.repo)}</td><td><b class="gate-${esc(String(x.gate).toLowerCase())}">${esc(x.gate)}</b></td><td>${x.findings}</td><td>${x.duration_ms} ms</td></tr>`).join("")}</tbody></table>` : `<p class="muted">No scans yet.</p>`;
  $("#events").innerHTML = a.events.length ? `<table><thead><tr><th>When</th><th>Event</th><th>Details</th></tr></thead><tbody>${a.events.slice(0, 15).map((e) => {
    const { recorded_at, prev_hash, chain_hash, event, ...rest } = e;
    return `<tr><td class="small mono nowrap">${esc(when(recorded_at))}</td><td><span class="evt">${esc(event)}</span></td><td><div class="kvs">${Object.entries(rest).slice(0, 8).map(([k, v]) => `<span><b>${esc(k)}</b> ${esc(typeof v === "object" ? JSON.stringify(v) : v)}</span>`).join("")}</div></td></tr>`;
  }).join("")}</tbody></table>` : `<p class="muted">No events yet.</p>`;
}

init().catch((e) => { $("#run-status").textContent = `Could not load: ${e.message}`; });

// One summary per result: what was checked, what could not be checked, and who needs to act.
function reviewSummaryHtml(s) {
  if (!s) return "";
  const list = (xs) => `<ul class="list small">${xs.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
  return `<div class="summary3">
    <div><b>Checked</b>${list(s.checked)}</div>
    <div><b>Could not check</b>${list(s.not_checked)}</div>
    <div><b>Who needs to act</b>${s.actions.map((a) => `<div class="small" style="margin-top:4px"><b>${esc(a.who)}:</b> ${esc(a.what)}${a.items.length ? list(a.items) : ""}</div>`).join("")}</div>
  </div><p class="small muted">${esc(s.caveat)}</p>`;
}

// CVSS 3.1 base vector under the severity badge, each metric explained on hover.
function cvssHtml(f) {
  const b = f.severity.cvss_breakdown || [];
  if (!b.length || f.severity.cvss_score == null) return "";
  return `<div class="cvss">${b.map((m) =>
    `<span title="${esc(m.name)}: ${esc(m.meaning)}">${esc(m.metric)}:${esc(m.value)}</span>`).join(" ")}</div>`;
}

// Context comparison: Ripple vs changed-files-only vs plain scanner + diff, on the change being reviewed.
$("#compare-run").addEventListener("click", async () => {
  const out = $("#compare");
  out.textContent = "Re-running the change with the two simpler approaches…";
  try {
    const c = await api(`/api/scans/${encodeURIComponent(scan.scan_id)}/compare`);
    const names = ["ripple", "changed_only", "plain_scanner_diff"];
    const st = (v) => v ? esc(v.replace("+non_actionable", ", non-actionable").replace(/_/g, " ")) : `<span class="muted">not reported</span>`;
    const head = names.map((n) => {
      const a = c.approaches[n];
      const read = n === "plain_scanner_diff" ? "whole repository, twice" : `${a.files}/${a.files_total} files, ${a.loc}/${a.loc_total} lines`;
      const score = c.labelled ? `<div><b>${a.correct}/${a.of}</b> statuses correct</div>` : "";
      return `<th>${esc(a.label)}<div class="small muted">${read}</div>${score}<div class="small">gate <b>${esc(a.gate)}</b></div></th>`;
    }).join("");
    const rows = c.rows.map((r) => `<tr><td>${esc(r.what)}${r.expected ? `<div class="small muted">expected: ${st(r.expected)}</div>` : ""}</td>${names.map((n) => {
      const mark = r.ok ? (r.ok[n] ? ` <span class="ok">✓</span>` : ` <span class="bad">✗</span>`) : "";
      return `<td class="small">${st(r[n])}${mark}</td>`;
    }).join("")}</tr>`).join("");
    out.innerHTML = `<table><thead><tr><th>Finding</th>${head}</tr></thead><tbody>${rows || `<tr><td colspan="4" class="muted">All three approaches agree on this change.</td></tr>`}</tbody></table>
      <p class="small muted">${c.labelled ? `✓/✗ against our labels, expected gate ${esc(c.expected_gate)}` : "Only rows where the approaches disagree."}</p>`;
  } catch (e) { out.textContent = `Could not compare: ${e.message}`; }
});
