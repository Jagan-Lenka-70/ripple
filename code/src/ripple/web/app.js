"use strict";
// Ripple web UI: plain JavaScript, no build step. Every value from the API is escaped before it is inserted.

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const STATUS_ORDER = ["newly_introduced", "exposed_by_change", "modified", "pre_existing_relevant", "resolved", "pre_existing_unrelated", "baseline"];
const STATUS_TITLE = {
  newly_introduced: "Newly introduced", exposed_by_change: "Exposed by this change", modified: "Modified by this change",
  pre_existing_relevant: "Pre-existing, relevant", resolved: "Resolved by this change", pre_existing_unrelated: "Pre-existing, unrelated (legacy backlog)",
  baseline: "Findings",
};
const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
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

$("#run").addEventListener("click", async () => {
  const btn = $("#run");
  const diff = $("#mode").value === "diff";
  const text = diff ? $("#patch-text").value.trim() : "";
  const sample = diff ? $("#patch").value : "";
  if (diff && !text && !sample) { $("#run-status").textContent = "Paste a diff or choose a diff file first."; return; }
  btn.disabled = true;
  $("#run-status").textContent = "Analysing…";
  const body = { repo: $("#repo").value, scope: $("#scope").value, patch: text ? null : (sample || null), patch_text: text || null, sarif: $("#sarif").value || null };
  try {
    const t0 = performance.now();
    scan = await api("/api/scans", { method: "POST", body: JSON.stringify(body) });
    filter = null;
    triage = null;
    renderScan();
    $("#run-status").textContent = `Done in ${Math.round(performance.now() - t0)} ms (engine ${Math.round(scan.duration_ms)} ms) · scan ${scan.scan_id}`;
    runTriage();
  } catch (e) {
    $("#run-status").textContent = `Error: ${e.message}`;
  } finally {
    btn.disabled = false;
    refreshQueueBadge();
  }
});

function sevBadge(f) {
  const s = f.severity;
  const score = s.cvss_score != null && s.level !== "info" ? ` ${s.cvss_score.toFixed(1)}` : "";
  return `<span class="sev ${esc(s.level)}">${esc(s.level)}${score}</span>`;
}

function renderScan() {
  $("#empty").classList.add("hidden");
  $("#result").classList.remove("hidden");
  const g = scan.gate;
  $("#gate").className = `card gate ${g.verdict}`;
  $("#gate").innerHTML = `<div class="verdict ${g.verdict}">${g.verdict}</div>
    <div><div class="muted small">Gate · mode <b>${esc(g.mode)}</b> · repository <b>${esc(scan.repo)}</b> · ${scan.mode === "diff" ? `change <b>${esc(scan.patch)}</b>` : "whole repository"}</div>
    <ul>${g.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}${g.blocking.map((b) => `<li class="bad">${esc(b)}</li>`).join("")}</ul></div>`;

  const a = scan.attack_surface;
  if (a) {
    const rows = [["Routes added", a.routes_added], ["Routes removed", a.routes_removed], ["Auth changes", a.auth_changes], ["API contract changes", a.contract_changes],
      ["Newly reachable sinks", a.newly_reachable_sinks], ["Exposure changes", a.exposure_changes], ["Dependency changes", a.dependency_changes]].filter((r) => r[1].length);
    $("#surface").innerHTML = `<h4>What the change did to the attack surface</h4><p><b>${esc(a.verdict)}</b></p>` +
      rows.map(([k, v]) => `<h4>${esc(k)}</h4><ul class="list">${v.map((x) => `<li class="mono">${esc(x)}</li>`).join("")}</ul>`).join("");
  } else {
    $("#surface").innerHTML = "";
  }
  const inv = scan.invalidated_decisions || [];
  $("#drift").innerHTML = (inv.length
    ? inv.map((d) => `<div class="drift-item ${esc(d.effect)}"><b>${esc(d.decision_id)}</b> on <code>${esc(d.anchor)}</code> — ${d.effect === "suspended" ? "<span class='bad'>suspended</span>" : "<span class='ok'>still valid</span>"}<div class="small">${esc(d.failing_assumption || d.detail)}</div></div>`).join("")
    : `<p class="muted small">No earlier decision depends on this code.</p>`);

  const counts = {};
  scan.findings.forEach((f) => { counts[f.change_status] = (counts[f.change_status] || 0) + 1; });
  $("#status-filter").innerHTML = `<span class="chip ${filter ? "" : "on"}" data-s="">all ${scan.findings.length}</span>` +
    STATUS_ORDER.filter((s) => counts[s]).map((s) => `<span class="chip ${filter === s ? "on" : ""}" data-s="${s}">${esc(STATUS_TITLE[s].split(" (")[0])} ${counts[s]}</span>`).join("");
  document.querySelectorAll("#status-filter .chip").forEach((c) => c.addEventListener("click", () => { filter = c.dataset.s || null; renderScan(); }));

  let html = "";
  for (const st of STATUS_ORDER) {
    if (filter && filter !== st) continue;
    const fs = scan.findings.filter((f) => f.change_status === st)
      .sort((x, y) => (x.actionability.verdict === "likely_non_actionable") - (y.actionability.verdict === "likely_non_actionable") || SEV[x.severity.level] - SEV[y.severity.level]);
    if (!fs.length) continue;
    html += `<div class="group-title">${esc(STATUS_TITLE[st])} · ${fs.length}</div><table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Confidence</th><th>Priority</th></tr></thead><tbody>`;
    for (const f of fs) {
      const na = f.actionability.verdict === "likely_non_actionable";
      const tags = [na ? "likely non-actionable" : "", f.actionability.verdict === "needs_context" ? "needs context" : "",
        f.memory_matches.length ? `memory: ${f.memory_matches[0].decision_id} ${f.memory_matches[0].applicability}` : "", f.tools.length > 1 ? f.tools.join("+") : ""].filter(Boolean);
      const cause = f.caused_by.length ? `<div class="cause">Caused by ${f.caused_by.slice(0, 2).map((c) => `<code>${esc(c.file.split("/").pop())}:${c.line}</code> ${esc(c.fact)}`).join("; ")}</div>` : "";
      html += `<tr class="finding ${na ? "na" : ""}" data-id="${esc(f.id)}"><td>${sevBadge(f)}${cvssHtml(f)}</td>
        <td><b>${esc(f.vuln_type)}</b> <span class="muted small">${esc(f.id)}</span><div class="small">${esc(f.message)}</div>${cause}
        <div>${tags.map((t) => `<span class="tag">${esc(t)}</span>`).join(" ")}</div></td>
        <td class="mono small">${esc(f.location.file)}:${f.location.start_line}<div class="muted">${esc(f.location.symbol || "")}</div></td>
        <td>${esc(f.confidence.level)} <span class="muted small">${f.confidence.score.toFixed(2)}</span></td><td>${esc(f.priority)}</td></tr>`;
    }
    html += "</tbody></table>";
  }
  $("#findings").innerHTML = html || `<p class="muted">No findings.</p>`;
  document.querySelectorAll("tr.finding").forEach((r) => r.addEventListener("click", () => openFinding(r.dataset.id)));

  $("#compare-card").classList.toggle("hidden", scan.mode !== "diff");
  $("#compare").innerHTML = "";
  const st = scan.context_stats;
  $("#ctx-stats").textContent = st ? `${st.items} items · ${st.files_in_scope}/${st.files_total} files · ${st.loc_in_scope}/${st.loc_total} LOC · ${st.pruned} pruned` : "";
  $("#context").innerHTML = scan.context_items.length
    ? `<table><thead><tr><th>Kind</th><th>Where</th><th>Why it was included</th></tr></thead><tbody>${scan.context_items.map((c) =>
      `<tr><td><span class="status">${esc(c.kind)}</span>${c.used_by_findings.length ? ` <span class="tag" title="used as evidence">used</span>` : ""}</td>
       <td class="mono small">${esc(c.file)}:${c.start_line}${c.symbol ? `<div class="muted">${esc(c.symbol)}</div>` : ""}</td><td class="small">${esc(c.rationale)}</td></tr>`).join("")}</tbody></table>` +
      (scan.pruned.length ? `<details><summary class="muted small">${scan.pruned.length} candidate(s) pruned, with reasons</summary><ul class="list small">${scan.pruned.map((p) => `<li><code>${esc(p.file)}</code> ${esc(p.symbol || "")}: ${esc(p.reason)}</li>`).join("")}</ul></details>` : "")
    : `<p class="muted">Whole-repository analysis: every file is in scope. For a change, Ripple reads the changed lines and only the context they need, and lists the reason for each item here.</p>`;

  $("#exports").innerHTML = [["md", "PR comment (Markdown)"], ["sarif", "SARIF 2.1.0"], ["assessment", "Assessment worksheets"], ["json", "JSON"]]
    .map(([f, l]) => `<a href="/api/scans/${encodeURIComponent(scan.scan_id)}/report?format=${f}" target="_blank" rel="noopener"><button class="small">${esc(l)}</button></a>`).join("");
  const c = scan.coverage;
  $("#coverage").innerHTML = `<b>${c.files_analysed}</b> of ${c.files_total} files analysed · <b>${c.routes}</b> routes, ${c.routes_with_auth} with authentication · call graph: ${c.edges_resolved} calls resolved, ${c.edges_unresolved} not resolved<br>
    <span class="muted">rule packs: ${esc(c.packs_matched.join(", ") || "generic")}</span>`;
  const by = (test) => scan.findings.filter(test).length;
  const both = by((f) => f.tools.length > 1), rippleOnly = by((f) => f.tools.length === 1 && f.tools[0] === "ripple"), otherOnly = by((f) => !f.tools.includes("ripple"));
  $("#detect").innerHTML = `<table><thead><tr><th>Detector</th><th>What it did on this run</th></tr></thead><tbody>${Object.entries(c.scanners).map(([k, v]) =>
    `<tr><td>${esc(k)}</td><td class="small">${esc(v)}</td></tr>`).join("")}</tbody></table>
    <p class="small"><b>${scan.findings.length}</b> findings after duplicates were merged: <b>${both}</b> reported by more than one detector, <b>${rippleOnly}</b> by Ripple's rules only, <b>${otherOnly}</b> by another detector only.
    ${c.scanner_errors.length ? `<span class="bad">${c.scanner_errors.length} detector error(s): ${esc(c.scanner_errors.join("; "))}</span>` : ""}</p>`;
  $("#summary").innerHTML = reviewSummaryHtml(scan.review_summary);
  renderPipe();
  renderTriage();
}

// The pipeline of the architecture, with what each stage did on this run.
function renderPipe() {
  const c = scan.coverage, st = scan.context_stats, g = scan.gate;
  const caused = scan.findings.filter((f) => ["newly_introduced", "exposed_by_change", "modified"].includes(f.change_status)).length;
  const stage = (id, title, lines, cls = "") => `<a class="stage ${cls}" href="#${id}"><b>${title}</b>${lines.map((l) => `<div class="small">${l}</div>`).join("")}</a>`;
  const model = !triage ? ["checking…"] : triage.enabled ? [`asked about ${triage.asked} finding(s)`, `${triage.settled} settled without it`] : ["not configured", `${triage.settled} settled without it`];
  const manual = !triage ? ["…"] : [`${triage.manual_check} for a person`, `${triage.no_manual_check} need no manual check`];
  $("#pipe").innerHTML = [
    stage("s-index", "1 Index", [`${c.files_total} files · ${c.routes} routes`, `${c.edges_resolved} calls resolved`]),
    stage("s-scope", "2 Scope", st ? [`${st.files_in_scope} of ${st.files_total} files read`, `${st.items} context items · ${st.pruned} pruned`] : [`all ${c.files_analysed} files`, "whole repository"]),
    stage("s-detect", "3 Detect", [`${scan.findings.length} findings`, `${Object.keys(c.scanners).length} detector(s)`]),
    stage("s-judge", "4 Judge", [scan.mode === "diff" ? `${caused} caused by the change` : "status, CVSS, confidence", `gate ${esc(g.verdict)}`], g.verdict === "BLOCK" ? "alert" : g.verdict === "PASS" ? "good" : ""),
    stage("s-model", "Model", model, triage && triage.enabled && triage.asked ? "" : "off"),
    stage("s-model", "Manual check", manual, triage && triage.manual_check ? "alert" : "off"),
    stage("s-act", "5 Act", ["verified fix · decision", "reports"]),
  ].join("");
}

// The model is asked only about findings the detectors could not settle. The CVSS score then decides who needs a person.
function renderTriage() {
  const out = $("#triage");
  if (!triage) { out.innerHTML = `<p class="muted">Checking which findings the detectors could not settle…</p>`; return; }
  const rule = `<p class="small muted">The model is asked only when the detectors disagree or neither can answer. The CVSS score decides who needs a person: 4.0 or higher always.
    Below that, only if the model thinks the finding is real. ${esc(triage.note)}</p>`;
  if (!triage.triage.length) { out.innerHTML = `<p><b>All ${triage.settled} findings were settled by the detectors.</b> The model was not asked and nothing waits for a manual check.</p>` + rule; return; }
  out.innerHTML = `<p><b>${triage.settled}</b> findings settled by the detectors · <b>${triage.triage.length}</b> not settled${triage.enabled ? ` · model <b>${esc(triage.model)}</b> asked about ${triage.asked}, ${triage.unanswered} without a usable answer` : " · no model configured"}
    · <b>${triage.manual_check}</b> go to a person, <b>${triage.no_manual_check}</b> need no manual check.</p>
    <table><thead><tr><th>Finding</th><th>Why the detectors could not settle it</th><th>CVSS</th><th>Model's answer</th><th>Route</th></tr></thead><tbody>${triage.triage.map((x) =>
    `<tr class="finding" data-id="${esc(x.finding_id)}"><td><b>${esc(x.vuln_type)}</b><div class="mono small">${esc(x.where)}</div></td><td class="small">${esc(x.why)}</td>
     <td>${x.cvss != null ? x.cvss.toFixed(1) : "–"}<div class="small muted">${esc(x.severity || "")}</div></td>
     <td class="small">${x.assessment ? `<b>${esc(x.assessment.replace(/_/g, " "))}</b>. ${esc(x.reasoning || "")} <i>${esc(x.question_for_owner || "")}</i>` : `<span class="muted">${triage.enabled ? "no usable answer" : "not asked"}</span>`}</td>
     <td><span class="route ${esc(x.route)}">${x.route === "manual_check" ? "manual check" : "no manual check"}</span><div class="small muted">${esc(x.route_reason)}</div></td></tr>`).join("")}</tbody></table>` + rule;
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
$("#model-review").addEventListener("click", runTriage);

function openFinding(id) {
  const f = scan.findings.find((x) => x.id === id);
  if (!f) return;
  const ex = f.exploitability;
  const ctx = scan.context_items.filter((c) => f.context_used.includes(c.id));
  $("#drawer-body").innerHTML = `
    <h2 id="drawer-title">${sevBadge(f)} ${esc(f.vuln_type)} <span class="muted small">${esc(f.id)}</span></h2>
    <p>${esc(f.message)}</p>
    <p><span class="status ${esc(f.change_status)}">${esc(f.change_status)}</span> ${esc(f.change_rationale || "")}</p>
    ${f.caused_by.length ? `<h4>Caused by (changed lines)</h4><ul class="list">${f.caused_by.map((c) => `<li><code>${esc(c.file)}:${c.line}</code> ${esc(c.fact)}</li>`).join("")}</ul>` : ""}
    <h4>Classification (inference)</h4>
    <div class="kv">
      <div>Standard mapping</div><div>${esc([f.cwe, f.owasp_2025, ...f.compliance].filter(Boolean).join(" · "))}</div>
      <div>Severity</div><div>${esc(f.severity.level)} ${f.severity.cvss_score != null ? f.severity.cvss_score.toFixed(1) : ""} <span class="mono small">${esc(f.severity.cvss_vector || "")}</span><div class="small muted">${esc(f.severity.rationale.join("; "))}</div></div>
      <div>Confidence</div><div>${esc(f.confidence.level)} (${f.confidence.score.toFixed(2)})<div class="small muted">${f.confidence.factors.map((x) => `${esc(x.name)} ${x.delta >= 0 ? "+" : ""}${x.delta.toFixed(2)}: ${esc(x.evidence)}`).join("<br>")}</div></div>
      <div>Actionability</div><div>${esc(f.actionability.verdict)} · disposition ${esc(f.disposition)}<div class="small muted">${esc(f.actionability.reasons.join("; "))}</div></div>
      <div>Reachable from</div><div>${ex.entry_points.length ? esc(ex.entry_points.join(", ")) + ` (${ex.authenticated === true ? "authenticated" : ex.authenticated === false ? "unauthenticated" : "auth unknown"})` : "no known entry point"}</div>
      <div>Priority / due</div><div>${esc(f.priority)} ${f.sla_due ? "· due " + esc(f.sla_due) : ""}</div>
      <div>Tools</div><div>${esc(f.tools.join(", "))}</div>
    </div>
    ${f.actionability.confirmation_question ? `<h4>Engineer confirmation needed</h4><p>❓ ${esc(f.actionability.confirmation_question)}</p>` : ""}
    <h4>Evidence (facts)</h4>
    ${f.evidence.map((e) => `<div class="ev"><div class="k">${esc(e.kind)} · ${esc(e.file || "")}${e.line ? ":" + e.line : ""}</div>${esc(e.detail)}${e.code ? `<div class="mono small muted">${esc(e.code)}</div>` : ""}</div>`).join("")}
    <pre>${esc(f.snippet)}</pre>
    ${ctx.length ? `<h4>Context items this verdict used</h4><ul class="list small">${ctx.map((c) => `<li><span class="status">${esc(c.kind)}</span> <code>${esc(c.file)}:${c.start_line}</code> ${esc(c.rationale)}</li>`).join("")}</ul>` : ""}
    ${f.memory_matches.length ? `<h4>Decision memory</h4>${f.memory_matches.map((m) => `<div class="ev"><div class="k">${esc(m.decision_id)} · ${esc(m.disposition)} · similarity ${m.similarity}</div><b>${esc(m.applicability)}</b> — ${esc(m.reasons.join("; "))}<div class="small muted">${esc(m.rationale)}</div>
        ${m.applicability.startsWith("likely_applicable") ? `<button class="small confirm" data-d="${esc(m.decision_id)}">Confirm it applies…</button>` : ""}</div>`).join("")}` : ""}
    ${f.precedents.length ? `<h4>Precedents</h4>${f.precedents.map((p) => `<div class="ev"><div class="k">${esc(p.id)} · ${esc(p.system)} · ${esc(p.disposition)}${p.verified ? " · verified" : ""}</div>${esc(p.fix_summary || p.summary)}<div class="small muted">${esc(p.note || "")}</div></div>`).join("")}` : ""}
    <h4>Remediation</h4><p>${esc(f.remediation.summary)} ${f.remediation.standard_ref ? `<span class="muted">(${esc(f.remediation.standard_ref)})</span>` : ""}</p>
    ${f.change_status !== "resolved" ? `<button id="fix" class="primary">Propose fix and verify</button> <span class="muted small">applies the fix to a copy, rescans, runs the repository tests and a generated regression test</span>` : ""}
    <div id="fix-out"></div>
    ${f.change_status !== "resolved" ? `<h4>Record a decision</h4>
    <div class="form">
      <label for="d-disp">Disposition</label><select id="d-disp"><option>false_positive</option><option>accepted_risk</option><option>mitigated_by_control</option><option>needs_context</option><option>true_positive</option></select>
      <label for="d-why">Rationale</label><textarea id="d-why" placeholder="Why — the facts a later reviewer must re-check"></textarea>
      <label for="d-type">Assumption check</label><select id="d-type"><option value="manual">manual (engineer re-confirms)</option><option value="only_called_via">only_called_via</option><option value="value_from_allowlist">value_from_allowlist</option><option value="no_network_io">no_network_io</option><option value="route_has_auth">route_has_auth</option></select>
      <label for="d-params">Check parameters</label><input id="d-params" placeholder='JSON, e.g. {"function":"DocumentStore.read_by_name","callers":["DocumentService.read"]}'>
      <label for="d-ev">Supporting evidence</label><div><select id="d-ev-type"><option>ticket</option><option>link</option><option>test</option><option value="control_id">control id</option><option>comment</option></select> <input id="d-ev" placeholder="optional, e.g. SEC-1042"></div>
      <label for="d-days">Valid for (days)</label><input id="d-days" type="number" value="90" min="1" max="90">
      <label for="d-actor">Your name</label><input id="d-actor" placeholder="e.g. alice.appsec">
      <span></span><div><button id="d-save">Record decision</button> <span id="d-out" class="small"></span></div>
    </div>` : ""}`;
  $("#drawer").classList.remove("hidden");
  const fixBtn = $("#fix");
  if (fixBtn) fixBtn.addEventListener("click", () => runFix(f, fixBtn));
  const save = $("#d-save");
  if (save) save.addEventListener("click", () => saveDecision(f));
  document.querySelectorAll(".confirm").forEach((b) => b.addEventListener("click", () => confirmReuse(f, b.dataset.d)));
}

async function runFix(f, btn) {
  btn.disabled = true;
  $("#fix-out").innerHTML = `<p class="muted">Applying the fix to a copy, rescanning and running tests… (about 5–15 s)</p>`;
  try {
    const r = await api(`/api/scans/${encodeURIComponent(scan.scan_id)}/findings/${encodeURIComponent(f.id)}/fix`, { method: "POST", body: JSON.stringify({ verify: true }) });
    if (!r.template) { $("#fix-out").innerHTML = `<p>${esc(r.message)}</p>`; return; }
    const v = r.verification;
    $("#fix-out").innerHTML = `<div class="verify ${esc(v.verdict)}"><b>${esc(v.verdict)}</b><ul class="list small">${v.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul></div>
      <h4>Patch</h4><pre>${esc(r.patch)}</pre>${r.regression_test ? `<h4>Generated regression test · ${esc(r.regression_path)}</h4><pre>${esc(r.regression_test)}</pre>` : ""}`;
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
    $("#d-out").innerHTML = `<span class="ok">${esc(d.decision_id)} recorded (${esc(d.status)})</span>${d.status === "pending_approval" ? " — needs a second approver (four-eyes)" : ""}`;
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
  const checks = d.assumptions.map((a) => `${esc(a.check?.type || "manual")}`).join(", ");
  const evidence = (d.evidence || []).map((e) => `${esc(e.type.replace("_", " "))} ${esc(e.value)}`).join("; ");
  return `<tr><td><b>${esc(d.decision_id)}</b><div class="muted small">${esc(d.kind)} v${d.version}</div></td>
    <td><span class="status">${esc(d.status)}</span><div class="small muted">${esc(d.status_reason || "")}</div></td>
    <td>${esc(d.disposition)}${d.fix ? `<div class="small">fix: ${esc(d.fix.outcome || "")}</div>` : ""}</td>
    <td class="small">${esc(d.rationale)}${checks ? `<div class="muted">checks: ${checks}</div>` : ""}${evidence ? `<div class="muted">evidence: ${evidence}</div>` : ""}</td>
    <td class="small">${esc(d.author)} → ${esc(d.approver || "—")}<div class="muted">${d.valid_until ? "until " + esc(d.valid_until) : ""}</div></td>
    <td>${actions ? actions(d) : ""}</td></tr>`;
}
const head = `<table><thead><tr><th>ID</th><th>Status</th><th>Disposition</th><th>Rationale</th><th>Owner → approver</th><th></th></tr></thead><tbody>`;

async function loadMemory() {
  const [ds, q] = await Promise.all([api("/api/decisions"), api("/api/review-queue")]);
  $("#queue").innerHTML = q.length ? head + q.map((d) => decisionRow(d, (x) => x.status === "pending_approval" ? `<button class="small approve" data-d="${esc(x.decision_id)}">Approve</button>` : "")).join("") + "</tbody></table>"
    : `<p class="muted">Nothing waiting. Suspended, expired and unapproved decisions appear here.</p>`;
  const own = ds.filter((d) => d.kind === "decision"), prec = ds.filter((d) => d.kind === "precedent");
  $("#decisions").innerHTML = (own.length ? head + own.map((d) => decisionRow(d)).join("") + "</tbody></table>" : `<p class="muted">No decisions yet.</p>`) +
    (prec.length ? `<h4>Imported precedents (other systems: shown as context, never applied)</h4>` + head + prec.map((d) => decisionRow(d)).join("") + "</tbody></table>" : "");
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
  try { const r = await api("/api/demo/seed", { method: "POST" }); alert(r.log.join("\n") || "Already seeded."); loadMemory(); refreshQueueBadge(); }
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
  const fs = t.full_scans, top = Math.max(1, ...fs.map((s) => s.critical_high)), W = 26, H = 120;
  $("#trend-open").innerHTML = fs.length ? `<svg class="chart" role="img" aria-label="Open critical and high findings per full scan" width="${fs.length * W + 34}" height="${H + 22}">
      <line x1="30" y1="${H}" x2="${fs.length * W + 34}" y2="${H}" class="axis"/><text x="26" y="12" class="tick" text-anchor="end">${top}</text><text x="26" y="${H}" class="tick" text-anchor="end">0</text>
      ${fs.map((s, i) => { const h = Math.round((s.critical_high / top) * (H - 10)); return `<g><title>${esc(`${when(s.started_at)} · ${s.repo} · ${sev(s.by_severity)} · gate ${s.gate}`)}</title>
        <rect x="${32 + i * W}" y="0" width="${W - 2}" height="${H}" fill="transparent"/><rect x="${35 + i * W}" y="${H - h}" width="${W - 8}" height="${h}" rx="3" class="bar"/>
        <text x="${32 + i * W + (W - 2) / 2}" y="${H - h - 4}" class="tick" text-anchor="middle">${s.critical_high}</text></g>`; }).join("")}
    </svg>
    <table><thead><tr><th>When (UTC)</th><th>Repository</th><th>Open findings</th><th>By severity</th><th>Gate</th></tr></thead><tbody>${fs.slice().reverse().map((s) =>
      `<tr><td class="small mono">${esc(when(s.started_at))}</td><td>${esc(s.repo)}</td><td>${s.open}</td><td class="small">${esc(sev(s.by_severity))}</td><td>${esc(s.gate)}</td></tr>`).join("")}</tbody></table>` : none;
  $("#trend-changes").innerHTML = t.changes.length ? `<table><thead><tr><th>When (UTC)</th><th>Repository</th><th>Change</th><th>Gate</th><th>Caused by the change</th><th>Critical or high</th><th>Resolved</th><th>Decisions suspended</th></tr></thead><tbody>${t.changes.slice().reverse().map((c) =>
    `<tr><td class="small mono">${esc(when(c.started_at))}</td><td>${esc(c.repo)}</td><td>${esc(c.change || "")}</td><td><b class="gate-${esc(String(c.gate).toLowerCase())}">${esc(c.gate)}</b></td><td>${c.caused}</td><td>${c.caused_critical_high}</td><td>${c.resolved}</td><td>${c.decisions_suspended}</td></tr>`).join("")}</tbody></table>` : none;
  const tm = Math.max(1, ...t.types.map((y) => y.count));
  $("#trend-types").innerHTML = t.types.length ? t.types.map((y) => `<div class="hbar" title="${esc(`${y.vuln_type}: ${y.count}`)}"><span class="hbar-label">${esc(y.vuln_type)}</span><span class="hbar-track"><span class="hbar-fill" style="width:${(y.count / tm) * 100}%"></span></span><b>${y.count}</b></div>`).join("") : none;
}
$("#trend-repo").addEventListener("change", loadTrends);

// ------------------------------------------------------------ audit
async function loadAudit() {
  const [a, s] = await Promise.all([api("/api/audit"), api("/api/scans")]);
  const chain = (n, c) => `<p>${esc(n)}: <span class="${c.ok ? "ok" : "bad"}">${c.ok ? "✓" : "✗"} ${esc(c.detail)}</span></p>`;
  $("#chains").innerHTML = `<p class="muted">Decisions and events are append-only and hash-chained: editing any past line breaks the chain.</p>` +
    chain("decisions.jsonl", a.decisions_chain) + chain("audit.jsonl", a.audit_chain);
  $("#scans").innerHTML = s.length ? `<table><thead><tr><th>Scan</th><th>Mode</th><th>Change</th><th>Gate</th><th>Findings</th><th>Time</th></tr></thead><tbody>${s.map((x) =>
    `<tr><td class="mono">${esc(x.scan_id)}</td><td>${esc(x.mode)}</td><td>${esc(x.patch || x.repo)}</td><td>${esc(x.gate)}</td><td>${x.findings}</td><td>${x.duration_ms} ms</td></tr>`).join("")}</tbody></table>` : `<p class="muted">No scans yet.</p>`;
  $("#events").innerHTML = a.events.length ? `<table><thead><tr><th>When</th><th>Event</th><th>Details</th></tr></thead><tbody>${a.events.map((e) => {
    const { recorded_at, prev_hash, chain_hash, event, ...rest } = e;
    return `<tr><td class="small mono">${esc(recorded_at)}</td><td>${esc(event)}</td><td class="small mono">${esc(JSON.stringify(rest))}</td></tr>`;
  }).join("")}</tbody></table>` : `<p class="muted">No events yet.</p>`;
}

init().catch((e) => { $("#run-status").textContent = `Could not load: ${e.message}`; });

// One summary per result: what was checked, what could not be checked, and who needs to act.
function reviewSummaryHtml(s) {
  if (!s) return "";
  const list = (xs) => `<ul class="list small">${xs.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
  return `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin-bottom:10px">
    <div><b>Checked</b>${list(s.checked)}</div>
    <div><b>Could not check</b>${list(s.not_checked)}</div>
    <div><b>Who needs to act</b>${s.actions.map((a) => `<div class="small" style="margin-top:4px"><b>${esc(a.who)}:</b> ${esc(a.what)}${a.items.length ? list(a.items) : ""}</div>`).join("")}</div>
  </div><p class="small muted">${esc(s.caveat)}</p>`;
}

// CVSS 3.1 base vector under the severity badge, each metric explained on hover.
function cvssHtml(f) {
  const b = f.severity.cvss_breakdown || [];
  if (!b.length || f.severity.cvss_score == null) return "";
  return `<div class="small muted" style="margin-top:3px">CVSS 3.1 <b>${f.severity.cvss_score.toFixed(1)}</b><br>${b.map((m) =>
    `<span title="${esc(m.name)}: ${esc(m.meaning)}">${esc(m.metric)}:${esc(m.value)}</span>`).join(" ")}</div>`;
}

// Context comparison: Ripple vs changed-files-only vs plain scanner + diff, on the change being reviewed.
$("#compare-run").addEventListener("click", async () => {
  const out = $("#compare");
  out.textContent = "Re-running the change with the two simpler approaches…";
  try {
    const c = await api(`/api/scans/${encodeURIComponent(scan.scan_id)}/compare`);
    const names = ["ripple", "changed_only", "plain_scanner_diff"];
    const st = (v) => v ? esc(v.replace("+non_actionable", " · non-actionable").replace(/_/g, " ")) : `<span class="muted">not reported</span>`;
    const head = names.map((n) => {
      const a = c.approaches[n];
      const read = n === "plain_scanner_diff" ? "whole repository, twice" : `${a.files}/${a.files_total} files · ${a.loc}/${a.loc_total} LOC`;
      const score = c.labelled ? `<div><b>${a.correct}/${a.of}</b> statuses correct</div>` : "";
      return `<th>${esc(a.label)}<div class="small muted">${read}</div>${score}<div class="small">gate <b>${esc(a.gate)}</b></div></th>`;
    }).join("");
    const rows = c.rows.map((r) => `<tr><td>${esc(r.what)}${r.expected ? `<div class="small muted">expected: ${st(r.expected)}</div>` : ""}</td>${names.map((n) => {
      const mark = r.ok ? (r.ok[n] ? ` <span class="ok">✓</span>` : ` <span class="bad">✗</span>`) : "";
      return `<td class="small">${st(r[n])}${mark}</td>`;
    }).join("")}</tr>`).join("");
    out.innerHTML = `<table><thead><tr><th>Finding</th>${head}</tr></thead><tbody>${rows || `<tr><td colspan="4" class="muted">All three approaches agree on this change.</td></tr>`}</tbody></table>
      <p class="small muted">${c.labelled ? `Labelled evaluation change (expected gate ${esc(c.expected_gate)}); ✓/✗ against the labels in code/eval/ground_truth.yaml.` : "Not a labelled change: the table shows only where the approaches disagree."}</p>`;
  } catch (e) { out.textContent = `Could not compare: ${e.message}`; }
});
