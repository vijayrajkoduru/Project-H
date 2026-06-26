"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  token: localStorage.getItem("osint_token") || null,
  officer: null,
  caseId: null,
  cases: [],
};

// ----------------------------- API helper --------------------------------
async function api(path, { method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  const res = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch (_) {}
  if (!res.ok) {
    // A 401 on anything other than the login call itself means the session
    // expired/was revoked — bounce cleanly to login (local only, no recursion).
    if (res.status === 401 && !path.includes("/api/auth/login")) {
      clearSession("Session expired — please sign in again.");
    }
    const err = new Error((data && data.detail) || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// Purely local — clears state and shows the login screen. No network call,
// so it can never recurse through api().
function clearSession(message) {
  state.token = null; state.officer = null; state.caseId = null;
  localStorage.removeItem("osint_token");
  if ($("app-view")) $("app-view").classList.add("hidden");
  if ($("login-view")) $("login-view").classList.remove("hidden");
  if ($("login-err")) $("login-err").textContent = message || "";
}

// ----------------------------- auth --------------------------------------
async function login() {
  const username = $("login-user").value.trim();
  const password = $("login-pass").value;
  $("login-err").textContent = "";
  try {
    const r = await api("/api/auth/login", { method: "POST", body: { username, password } });
    state.token = r.token;
    state.officer = r.officer;
    localStorage.setItem("osint_token", r.token);
    await enterApp();
  } catch (e) {
    $("login-err").textContent = e.status === 401 ? "Invalid username or password" : e.message;
  }
}

async function logout() {
  try { await api("/api/auth/logout", { method: "POST" }); } catch (_) {}
  clearSession();
}

async function enterApp() {
  if (!state.officer) state.officer = await api("/api/auth/me");
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  $("who-name").textContent = state.officer.full_name;
  $("who-role").textContent = state.officer.role;
  // audit tab only for supervisor/admin
  if (!["supervisor", "admin"].includes(state.officer.role)) {
    $("tab-audit-btn").style.display = "none";
  }
  await loadCases();
  switchTab("dashboard");
}

// ----------------------------- cases -------------------------------------
async function loadCases() {
  const r = await api("/api/cases?status=open");
  state.cases = r.cases;
  const sel = $("case-select");
  sel.innerHTML = '<option value="">-- select a case --</option>' +
    state.cases.map((c) => `<option value="${c.id}">${c.case_number} · ${c.title}</option>`).join("");
  if (state.caseId) sel.value = state.caseId;
  updateCaseInfo();
}

function updateCaseInfo() {
  const c = state.cases.find((x) => x.id === state.caseId);
  const info = $("active-case-info");
  if (!c) {
    info.className = "case-info muted";
    info.textContent = "No engagement selected — pick or create one above.";
    if ($("run")) $("run").disabled = true;
  } else {
    info.className = "case-info active";
    info.innerHTML = `<strong>${c.case_number}</strong> — ${c.title} ` +
      `<span class="muted">| auth: ${c.authorization_ref || "n/a"} | scope: ${c.authority || c.fir_number || "n/a"}</span>`;
    if ($("run")) $("run").disabled = false;
  }
}

async function createCase() {
  $("cf-err").textContent = "";
  const body = {
    case_number: $("cf-number").value.trim(),
    title: $("cf-title").value.trim(),
    fir_number: $("cf-fir").value.trim() || null,
    authorization_ref: $("cf-auth").value.trim() || null,
    authority: $("cf-authority").value.trim() || null,
  };
  if (!body.case_number || !body.title) {
    $("cf-err").textContent = "Case number and title are required.";
    return;
  }
  try {
    const c = await api("/api/cases", { method: "POST", body });
    state.caseId = c.id;
    ["cf-number", "cf-title", "cf-fir", "cf-auth", "cf-authority"].forEach((i) => ($(i).value = ""));
    $("case-form").classList.add("hidden");
    await loadCases();
    reloadActiveTab();
  } catch (e) {
    $("cf-err").textContent = e.message;
  }
}

// ----------------------------- lookup render -----------------------------
function kv(k, v, cls) {
  const val = v === "" || v === null || v === undefined ? "&mdash;" : v;
  return `<div class="kv"><span class="k">${k}</span><span class="v ${cls || ""}">${val}</span></div>`;
}

function renderIntel(intel) {
  const lt = intel.line_type || "UNKNOWN";
  $("intel").innerHTML =
    kv("E.164", intel.e164) +
    kv("Valid", intel.valid ? "YES" : "NO", intel.valid ? "good" : "bad") +
    kv("International", intel.international) +
    kv("National", intel.national) +
    kv("Country", intel.country ? `${intel.country} (+${intel.country_code})` : "") +
    kv("Region", intel.region) +
    kv("Location", intel.location) +
    kv("Carrier", intel.carrier) +
    kv("Line type", `<span class="badge ${lt}">${lt}</span>`) +
    kv("Timezone", (intel.timezones || []).join(", "));
}

function renderRisk(risk) {
  const score = risk.score || 0;
  $("risk-score").textContent = score;
  const lvl = $("risk-level");
  lvl.textContent = risk.level;
  lvl.className = "risk-level " + (risk.level || "INFO");
  const color = risk.level === "HIGH" ? "#f43f5e" : risk.level === "MEDIUM" ? "#f59e0b" :
                risk.level === "LOW" ? "#38bdf8" : "#2dd4bf";
  const deg = Math.round((score / 100) * 360);
  $("risk-gauge").style.background = `conic-gradient(${color} ${deg}deg, var(--line) ${deg}deg)`;
  $("risk-factors").innerHTML = (risk.factors || []).map((f) => `<li>${f}</li>`).join("");
  $("risk-recs").innerHTML = (risk.recommendations || []).map((r) => `<li>${r}</li>`).join("");
}

function chips(arr) {
  if (!arr || !arr.length) return '<span class="muted">none found</span>';
  return arr.map((x) => `<span class="chip">${x}</span>`).join("");
}

function renderAccounts(a) {
  const body = $("accounts-body");
  if (!a || !a.enabled) {
    const why = (a && a.note) || "no provider configured";
    body.innerHTML = `<div class="breach-off"><span class="dot off"></span> Automated lookup disabled
      <span class="muted"> (${why})</span>
      <p class="muted setup">Add a licensed OSINT feed key (OSINT_INDUSTRIES_KEY) to auto-detect social accounts. See README.</p></div>`;
    return;
  }
  const found = (a.accounts || []).filter((x) => x.found);
  const head = `<div class="breach-on"><span class="dot ${found.length ? "hit" : "ok"}"></span>
      <strong>${a.provider}</strong>
      <span class="muted"> — ${found.length ? found.length + " account(s) found" : "no discoverable accounts"}</span></div>`;
  const cards = (a.accounts || []).map((x) => {
    const cls = x.found ? "acct found" : "acct none";
    const pic = x.photo ? `<img class="acct-pic" src="${x.photo}" referrerpolicy="no-referrer" onerror="this.style.display='none'"/>` : `<span class="acct-pic ph">${(x.platform||'?')[0].toUpperCase()}</span>`;
    const open = x.url ? `<a class="acct-open" href="${x.url}" target="_blank" rel="noopener noreferrer">open profile</a>` : "";
    const badge = x.found ? `<span class="acct-badge yes">FOUND</span>` : `<span class="acct-badge no">none</span>`;
    return `<div class="${cls}">${pic}
        <div class="acct-meta">
          <div class="acct-top"><span class="acct-platform">${x.platform}</span>${badge}</div>
          <div class="acct-name">${x.name || (x.found ? "registered" : "not registered")}</div>
          ${open}
        </div></div>`;
  }).join("");
  body.innerHTML = head + `<div class="acct-grid">${cards}</div>`;
}

function renderBreach(b) {
  const body = $("breach-body");
  if (!b || !b.enabled) {
    const why = (b && b.note) || "no provider configured";
    body.innerHTML = `<div class="breach-off"><span class="dot off"></span> Breach check disabled
      <span class="muted"> (${why})</span>
      <p class="muted setup">Add an API key to enable phone&rarr;email correlation. See README.</p></div>`;
    return;
  }
  const hits = (b.emails && b.emails.length) || (b.usernames && b.usernames.length);
  body.innerHTML =
    `<div class="breach-on"><span class="dot ${hits ? "hit" : "ok"}"></span>
      <strong>${b.provider}</strong>
      <span class="muted"> — ${hits ? "matches found" : "no leaked records"}</span></div>` +
    kv("Emails", chips(b.emails)) + kv("Usernames", chips(b.usernames)) + kv("Sources", chips(b.breaches));
}

function linkCard(item) {
  const via = item.via ? `<span class="via">${item.via}</span>` : "";
  return `<a class="lnk" href="${item.url}" target="_blank" rel="noopener noreferrer">
      <span class="p">${item.platform}</span>${via}
      <span class="m">${item.method}</span></a>`;
}

function renderSocial(social) {
  $("social-messaging").innerHTML = (social.messaging || []).map(linkCard).join("");
  $("social-directories").innerHTML = (social.directories || []).map(linkCard).join("");
  $("social-search").innerHTML = (social.search || []).map(linkCard).join("");
}

async function runLookup() {
  if (!state.caseId) { setStatus("Select or create a case first.", true); return; }
  const number = $("number").value.trim();
  if (!number) { setStatus("Enter a phone number.", true); return; }
  $("run").disabled = true;
  setStatus("Analyzing...");
  $("results").classList.add("hidden");
  try {
    const data = await api("/api/lookup", {
      method: "POST",
      body: { number, region: $("region").value.trim() || null, case_id: state.caseId },
    });
    if (!data.ok) { setStatus(data.note || "Could not parse that number.", true); return; }
    renderIntel(data.intel);
    renderRisk(data.risk);
    renderAccounts(data.accounts);
    renderBreach(data.breach);
    renderSocial(data.social);
    $("results").classList.remove("hidden");
    setStatus(data.note || "");
  } catch (e) {
    setStatus(e.message, true);
  } finally {
    $("run").disabled = false;
  }
}

function setStatus(msg, isErr) {
  $("status").textContent = msg || "";
  $("status").className = "status" + (isErr ? " err" : "");
}

function setEmailStatus(msg, isErr) {
  $("email-status").textContent = msg || "";
  $("email-status").className = "status" + (isErr ? " err" : "");
}

function renderEmail(data) {
  const g = data.gravatar || {};
  const acc = data.accounts || {};
  const found = (acc.accounts || []).filter((a) => a.found);

  let gravatarHtml;
  if (g.found) {
    gravatarHtml = `<div class="acct found"><img class="acct-pic" src="${g.avatar}" referrerpolicy="no-referrer" onerror="this.style.display='none'"/>
      <div class="acct-meta"><div class="acct-top"><span class="acct-platform">Gravatar</span><span class="acct-badge yes">FOUND</span></div>
      <a class="acct-open" href="${g.profile}" target="_blank" rel="noopener noreferrer">open profile</a></div></div>`;
  } else {
    gravatarHtml = `<div class="acct none"><span class="acct-pic ph">G</span>
      <div class="acct-meta"><div class="acct-top"><span class="acct-platform">Gravatar</span><span class="acct-badge no">none</span></div></div></div>`;
  }

  let accHtml;
  if (!acc.enabled) {
    accHtml = `<div class="breach-off"><span class="dot off"></span> Site check disabled
      <span class="muted"> (${acc.note || "holehe not installed"})</span>
      <p class="muted setup">Run <code>pip install holehe</code> to check 120+ sites. Gravatar still works above.</p></div>`;
  } else {
    const head = `<div class="breach-on"><span class="dot ${found.length ? "hit" : "ok"}"></span>
      <strong>${acc.provider || "holehe"}</strong>
      <span class="muted"> — ${acc.note || ""}</span></div>`;
    const chipsHtml = found.length
      ? `<div class="links">${found.map((a) => `<span class="chip on">${a.platform}</span>`).join("")}</div>`
      : `<span class="muted">no accounts found for this email</span>`;
    accHtml = head + chipsHtml;
  }

  $("email-body").innerHTML =
    `<div class="acct-grid" style="margin-bottom:14px">${gravatarHtml}</div>` + accHtml;
}

async function runEmail() {
  if (!state.caseId) { setEmailStatus("Select or create a case first.", true); return; }
  const email = $("email").value.trim();
  if (!email) { setEmailStatus("Enter an email.", true); return; }
  $("run-email").disabled = true;
  setEmailStatus("Checking 120+ sites — this can take ~30s...");
  $("email-results").classList.add("hidden");
  try {
    const data = await api("/api/email_lookup", {
      method: "POST",
      body: { email, case_id: state.caseId },
    });
    if (!data.ok) { setEmailStatus(data.note || "Invalid email.", true); return; }
    renderEmail(data);
    $("email-results").classList.remove("hidden");
    setEmailStatus("");
  } catch (e) {
    setEmailStatus(e.message, true);
  } finally {
    $("run-email").disabled = false;
  }
}

// ----------------------------- audit -------------------------------------
async function loadAudit() {
  try {
    const v = await api("/api/audit/verify");
    const banner = $("chain-banner");
    if (v.ok) {
      banner.className = "chain-banner ok";
      banner.innerHTML = `<span class="dot ok"></span> Audit chain intact — ${v.verified} entries verified, no tampering detected.`;
    } else {
      banner.className = "chain-banner bad";
      banner.innerHTML = `<span class="dot hit"></span> TAMPERING DETECTED — chain breaks at entry #${v.broken_at}.`;
    }
    const r = await api("/api/audit?limit=300");
    $("audit-rows").innerHTML = r.entries.map((e) => `
      <tr>
        <td>${(e.ts || "").replace("T", " ").slice(0, 19)}</td>
        <td>${e.officer_name || "—"}</td>
        <td>${e.case_number || "—"}</td>
        <td><span class="act act-${e.action}">${e.action}</span></td>
        <td>${e.target_value || "—"}</td>
      </tr>`).join("");
  } catch (e) {
    $("chain-banner").className = "chain-banner";
    $("chain-banner").textContent = e.message;
  }
}

// ----------------------------- methodology (ATT&CK) ----------------------
const STATUS_CYCLE = ["not_started", "in_progress", "tested", "not_applicable"];
let attackMatrix = null;

async function loadMethodology() {
  if (!state.caseId) { $("attack-matrix").innerHTML = '<p class="muted">Select an engagement first.</p>'; return; }
  const data = await api(`/api/engagements/${state.caseId}/methodology`);
  attackMatrix = data.matrix;
  renderCoverage(data.coverage, data.matrix);
  renderMatrix(data.matrix, data.status);
}

function renderCoverage(cov, matrix) {
  const total = matrix.reduce((n, col) => n + col.techniques.length, 0);
  const tested = cov.tested || 0, prog = cov.in_progress || 0, na = cov.not_applicable || 0;
  const done = tested + na;
  const pct = total ? Math.round((done / total) * 100) : 0;
  $("meth-coverage").innerHTML =
    `<div class="cov-head"><strong>ATT&CK coverage</strong>
       <span>${tested} tested · ${prog} in progress · ${na} N/A · ${total} total — <b>${pct}%</b> covered</span></div>
     <div class="cov-track"><div class="cov-fill" style="width:${pct}%"></div></div>`;
}

function renderMatrix(matrix, status) {
  $("attack-matrix").innerHTML = matrix.map((col) => {
    const cells = col.techniques.map((t) => {
      const st = (status[t.id] && status[t.id].status) || "not_started";
      return `<div class="tcell ${st}" data-tid="${t.id}" title="${t.id} — ${t.name} (click to cycle status)">
          <span class="tdot"></span><span class="tid">${t.id}</span><span class="tname">${t.name}</span></div>`;
    }).join("");
    return `<div class="tcol">
        <div class="thead">${col.tactic.name}<span class="tcount">${col.techniques.length}</span></div>
        ${cells}</div>`;
  }).join("");
  document.querySelectorAll(".tcell").forEach((el) =>
    el.addEventListener("click", () => cycleTechnique(el)));
}

async function cycleTechnique(el) {
  const tid = el.dataset.tid;
  const cur = STATUS_CYCLE.find((s) => el.classList.contains(s)) || "not_started";
  const next = STATUS_CYCLE[(STATUS_CYCLE.indexOf(cur) + 1) % STATUS_CYCLE.length];
  STATUS_CYCLE.forEach((s) => el.classList.remove(s));
  el.classList.add(next);
  try {
    const r = await api(`/api/engagements/${state.caseId}/methodology`,
      { method: "POST", body: { technique_id: tid, status: next } });
    if (attackMatrix) renderCoverage(r.coverage, attackMatrix);
  } catch (e) { setStatus(e.message, true); }
}

// ----------------------------- findings ----------------------------------
async function loadFindings() {
  if (!state.caseId) { $("findings-list").innerHTML = '<p class="muted">Select an engagement first.</p>'; return; }
  const data = await api(`/api/engagements/${state.caseId}/findings`);
  $("find-count").textContent = data.findings.length ? `${data.findings.length} total` : "";
  $("findings-list").innerHTML = data.findings.length
    ? data.findings.map((f) => `<div class="finding sev-${f.severity}">
        <div class="finding-top"><span class="sev-badge ${f.severity}">${f.severity}</span>
          <strong>${f.title}</strong>
          ${f.technique_id ? `<span class="tmap">${f.technique_id}</span>` : ""}
          ${f.asset ? `<span class="muted">· ${f.asset}</span>` : ""}</div>
        ${f.description ? `<div class="finding-body">${f.description}</div>` : ""}
        ${f.poc ? `<div class="finding-sub"><b>PoC:</b> ${f.poc}</div>` : ""}
        ${f.remediation ? `<div class="finding-sub"><b>Fix:</b> ${f.remediation}</div>` : ""}
      </div>`).join("")
    : '<p class="muted">No findings yet.</p>';
}

async function addFinding() {
  if (!state.caseId) { $("ff-err").textContent = "Select an engagement first."; return; }
  const body = {
    title: $("ff-title").value.trim(), severity: $("ff-severity").value,
    technique_id: $("ff-technique").value.trim() || null, asset: $("ff-asset").value.trim() || null,
    description: $("ff-desc").value.trim() || null, poc: $("ff-poc").value.trim() || null,
    remediation: $("ff-rem").value.trim() || null,
  };
  if (!body.title) { $("ff-err").textContent = "Title is required."; return; }
  try {
    await api(`/api/engagements/${state.caseId}/findings`, { method: "POST", body });
    ["ff-title", "ff-technique", "ff-asset", "ff-desc", "ff-poc", "ff-rem"].forEach((i) => ($(i).value = ""));
    $("ff-err").textContent = "";
    loadFindings();
  } catch (e) { $("ff-err").textContent = e.message; }
}

// ----------------------------- guided recon (Targets) --------------------
function escapeHtml(s) {
  return (s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function setReconStatus(msg, isErr) {
  $("recon-status").textContent = msg || "";
  $("recon-status").className = "status" + (isErr ? " err" : "");
}

let reconData = null;

// Auto-pick or create an engagement so the user never hits a wall.
async function ensureEngagement() {
  if (state.caseId) return true;
  try {
    if (state.cases && state.cases.length) {
      state.caseId = state.cases[0].id;
    } else {
      const c = await api("/api/cases", {
        method: "POST",
        body: { case_number: "RT-LAB-001", title: "Lab engagement", authorization_ref: "lab / localhost only" },
      });
      await loadCases();
      state.caseId = c.id;
    }
    $("case-select").value = state.caseId;
    updateCaseInfo();
    return true;
  } catch (e) {
    setReconStatus("Could not start an engagement: " + e.message, true);
    return false;
  }
}

async function loadLabTargets() {
  try {
    const d = await api("/api/lab-targets");
    $("lab-targets").innerHTML = d.targets.map((t) =>
      `<button class="labtgt" data-port="${t.port}">
         <span class="labtgt-name">${t.name} <span class="muted">:${t.port}</span></span>
         <span class="labtgt-desc">${t.desc}</span></button>`).join("");
    document.querySelectorAll(".labtgt").forEach((b) =>
      b.addEventListener("click", () => {
        const host = $("lab-host").value.trim() || "localhost";
        $("recon-target").value = host + ":" + b.dataset.port;
        runRecon();
      }));
  } catch (e) { /* sidebar may not be ready */ }
}

async function runRecon() {
  if (!(await ensureEngagement())) return;
  const target = $("recon-target").value.trim();
  if (!target) { setReconStatus("Enter a target.", true); return; }
  $("recon-btn").disabled = true;
  setReconStatus("Scanning " + target + " — this can take a few seconds...");
  $("recon-results").innerHTML = "";
  try {
    const d = await api("/api/recon", { method: "POST", body: { target, case_id: state.caseId } });
    if (!d.ok) { setReconStatus(d.error || "recon failed", true); return; }
    reconData = d;
    renderRecon(d);
    setReconStatus(`${d.open_ports.length} open port(s) · ${d.step_count} guided steps.`);
  } catch (e) { setReconStatus(e.message, true); }
  finally { $("recon-btn").disabled = false; }
}

// flat index of every step so buttons can reference one by number
function indexSteps(d) {
  const flat = [];
  d.phases.forEach((ph) => ph.steps.forEach((st) => { st._i = flat.length; flat.push(st); }));
  reconStepIndex = flat;
}
let reconStepIndex = [];

function webReconCard(d) {
  const blocks = [];
  (d.services || []).forEach((s) => {
    if (!s.web) return;
    const w = s.web;
    const tech = w.tech.length ? w.tech.map((t) => `<span class="chip">${t}</span>`).join("") : '<span class="muted">none detected</span>';
    const waf = w.waf ? `<span class="chip on">${w.waf}</span>` : '<span class="muted">none detected</span>';
    const miss = w.headers_missing.length ? w.headers_missing.map((h) => `<span class="chip miss">${h}</span>`).join("") : '<span class="muted">all present</span>';
    const files = w.files.length ? w.files.map((f) => `<div class="wfile"><code>${escapeHtml(f.path)}</code> <span class="muted">(${f.status}, ${f.len}b)</span></div>`).join("") : '<span class="muted">none found</span>';
    blocks.push(`<div class="webblock"><div class="webhdr">Port ${s.port}</div>
      ${kv("Tech stack", tech)}${kv("WAF", waf)}${kv("Missing security headers", miss)}${kv("Interesting files", files)}</div>`);
  });
  const subs = (d.subdomains && d.subdomains.length)
    ? d.subdomains.map((x) => `<span class="chip">${escapeHtml(x)}</span>`).join("") : "";
  if (!blocks.length && !subs) return "";
  return `<div class="card"><h2>Web recon <span class="hint">tech &middot; WAF &middot; headers &middot; files &middot; subdomains</span></h2>
    ${blocks.join("")}
    ${subs ? `<div class="webblock"><div class="webhdr">Subdomains (${d.subdomains.length})</div><div class="links">${subs}</div></div>` : ""}
  </div>`;
}

function renderRecon(d) {
  indexSteps(d);
  const svc = d.services.map((s) => {
    const h = s.http;
    const info = h
      ? `${h.app ? `<span class="appbadge">${h.app}</span>` : ""} ${h.server || ""} ${h.title ? "· " + escapeHtml(h.title) : ""} <span class="muted">(HTTP ${h.status})</span>`
      : `<span class="muted">${escapeHtml(s.banner) || "open"}</span>`;
    return `<div class="svc"><span class="svc-port">${s.port}</span><span class="svc-name">${s.service}</span><span class="svc-info">${info}</span></div>`;
  }).join("");

  const phasesHtml = d.phases.map((ph) => {
    if (!ph.steps.length) return "";
    const steps = ph.steps.map((st) => {
      const cmd = `<div class="sug-cmd"><code>${escapeHtml(st.action)}</code>` +
        (st.auto ? "" : `<button class="copybtn ghost" data-i="${st._i}">copy</button>`) + `</div>`;
      const actions = st.auto ? "" :
        `<div class="sug-actions">
           <button class="ghost mark-btn" data-tid="${st.technique_id}">Mark tested</button>
           <button class="ghost find-btn" data-i="${st._i}">Log finding</button>
         </div>`;
      return `<div class="step ${st.auto ? "auto" : ""}">
          <div class="step-top"><span class="tmap">${st.technique_id}</span><strong>${escapeHtml(st.title)}</strong>
            ${st.tool ? `<span class="tool">${st.tool}</span>` : ""}</div>
          ${cmd}
          <div class="step-look"><span class="look-label">look for:</span> ${escapeHtml(st.look_for)}</div>
          ${actions}</div>`;
    }).join("");
    return `<div class="phase">
        <div class="phase-head"><span class="phase-name">${ph.name}</span><span class="phase-goal">${ph.goal}</span></div>
        <div class="phase-steps">${steps}</div></div>`;
  }).join("");

  $("recon-results").innerHTML =
    `<div class="card"><h2>Discovered services</h2>${svc || '<p class="muted">no open ports found — host may be filtered/down, or unreachable from where the platform runs</p>'}</div>
     ${webReconCard(d)}
     <div class="card"><h2>Guided walkthrough <span class="hint">work down the phases — run each in Kali</span></h2>
       <div class="walkthrough">${phasesHtml || '<p class="muted">no steps</p>'}</div></div>`;

  document.querySelectorAll(".copybtn").forEach((b) =>
    b.addEventListener("click", () => {
      navigator.clipboard.writeText(reconStepIndex[+b.dataset.i].action);
      b.textContent = "copied"; setTimeout(() => (b.textContent = "copy"), 1200);
    }));
  document.querySelectorAll(".mark-btn").forEach((b) =>
    b.addEventListener("click", () => markFromRecon(b.dataset.tid, b)));
  document.querySelectorAll(".find-btn").forEach((b) =>
    b.addEventListener("click", () => findingFromRecon(+b.dataset.i)));
}

async function markFromRecon(tid, btn) {
  try {
    await api(`/api/engagements/${state.caseId}/methodology`, { method: "POST", body: { technique_id: tid, status: "tested" } });
    btn.textContent = "tested"; btn.classList.add("done");
  } catch (e) { setReconStatus(e.message, true); }
}

function findingFromRecon(i) {
  const x = reconStepIndex[i];
  switchTab("findings");
  setTimeout(() => {
    $("ff-title").value = `${x.title} — ${reconData.target}`;
    $("ff-technique").value = x.technique_id;
    $("ff-asset").value = reconData.target;
    $("ff-poc").value = x.action;
    $("ff-title").focus();
  }, 150);
}

// ----------------------------- dashboard ---------------------------------
async function loadDashboard() {
  const body = $("dash-body");
  if (!state.caseId) {
    body.innerHTML = '<div class="card"><p class="muted">Select or create an engagement (top bar) to see its dashboard.</p></div>';
    return;
  }
  try {
    const meth = await api(`/api/engagements/${state.caseId}/methodology`);
    const f = await api(`/api/engagements/${state.caseId}/findings`);
    const total = meth.matrix.reduce((n, c) => n + c.techniques.length, 0);
    const cov = meth.coverage;
    const tested = cov.tested || 0, prog = cov.in_progress || 0, na = cov.not_applicable || 0;
    const pct = total ? Math.round(((tested + na) / total) * 100) : 0;
    const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    f.findings.forEach((x) => (sev[x.severity] = (sev[x.severity] || 0) + 1));
    body.innerHTML =
      `<div class="dash-grid">
        <div class="stat"><div class="stat-n">${pct}%</div><div class="stat-l">ATT&CK coverage</div></div>
        <div class="stat"><div class="stat-n">${tested}</div><div class="stat-l">techniques tested</div></div>
        <div class="stat"><div class="stat-n">${prog}</div><div class="stat-l">in progress</div></div>
        <div class="stat"><div class="stat-n">${f.findings.length}</div><div class="stat-l">findings</div></div>
      </div>
      <div class="card"><h2>Findings by severity</h2><div class="sevbars">
        ${["critical", "high", "medium", "low", "info"].map((s) =>
          `<div class="sevrow"><span class="sev-badge ${s}">${s}</span><span class="sevn">${sev[s] || 0}</span></div>`).join("")}
      </div></div>`;
  } catch (e) {
    body.innerHTML = `<div class="card"><p class="status err">${e.message}</p></div>`;
  }
}

// ----------------------------- report preview ----------------------------
function loadReportPreview() {
  $("report-preview").innerHTML = '<p class="muted">Click "Generate report (preview)" to build the summary from coverage + findings.</p>';
}

async function generateReport() {
  if (!state.caseId) { $("report-preview").innerHTML = '<p class="status err">Select an engagement first.</p>'; return; }
  const meth = await api(`/api/engagements/${state.caseId}/methodology`);
  const f = await api(`/api/engagements/${state.caseId}/findings`);
  const total = meth.matrix.reduce((n, c) => n + c.techniques.length, 0);
  const cov = meth.coverage;
  const pct = total ? Math.round((((cov.tested || 0) + (cov.not_applicable || 0)) / total) * 100) : 0;
  const eng = state.cases.find((c) => c.id === state.caseId) || {};
  const rows = f.findings.map((x) =>
    `<tr><td><span class="sev-badge ${x.severity}">${x.severity}</span></td><td>${x.title}</td>
       <td>${x.technique_id || "-"}</td><td>${x.asset || "-"}</td></tr>`).join("");
  $("report-preview").innerHTML =
    `<div class="report-doc">
      <h3>Engagement Report — ${eng.case_number || ""}</h3>
      <p class="muted">${eng.title || ""} · ATT&CK coverage ${pct}% · ${f.findings.length} findings</p>
      <table class="audit-table"><thead><tr><th>Severity</th><th>Finding</th><th>ATT&CK</th><th>Asset</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4" class="muted">no findings logged yet</td></tr>'}</tbody></table>
      <p class="muted" style="margin-top:10px">PDF export is the next build — this is the live preview.</p>
    </div>`;
}

// ----------------------------- nav / tabs --------------------------------
const PANES = ["dashboard", "targets", "methodology", "findings", "report", "investigate", "audit"];
function switchTab(name) {
  document.querySelectorAll(".navitem").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  PANES.forEach((n) => $("tab-" + n).classList.toggle("hidden", n !== name));
  if (name === "dashboard") loadDashboard();
  if (name === "targets") loadLabTargets();
  if (name === "methodology") loadMethodology();
  if (name === "findings") loadFindings();
  if (name === "report") loadReportPreview();
  if (name === "audit") loadAudit();
}

// ----------------------------- wire up -----------------------------------
$("login-btn").addEventListener("click", login);
$("login-pass").addEventListener("keydown", (e) => { if (e.key === "Enter") login(); });
$("logout-btn").addEventListener("click", logout);

function reloadActiveTab() {
  const active = document.querySelector(".navitem.active");
  if (active) switchTab(active.dataset.tab);
}

$("case-select").addEventListener("change", (e) => {
  state.caseId = e.target.value ? parseInt(e.target.value, 10) : null;
  updateCaseInfo();
  reloadActiveTab();
});
$("ff-save").addEventListener("click", addFinding);
$("new-case-btn").addEventListener("click", () => $("case-form").classList.toggle("hidden"));
$("cf-save").addEventListener("click", createCase);
$("cf-cancel").addEventListener("click", () => $("case-form").classList.add("hidden"));

$("run").addEventListener("click", runLookup);
$("number").addEventListener("keydown", (e) => { if (e.key === "Enter") runLookup(); });
$("run-email").addEventListener("click", runEmail);
$("email").addEventListener("keydown", (e) => { if (e.key === "Enter") runEmail(); });
$("recon-btn").addEventListener("click", runRecon);
$("recon-target").addEventListener("keydown", (e) => { if (e.key === "Enter") runRecon(); });
document.querySelectorAll(".navitem").forEach((t) => t.addEventListener("click", () => switchTab(t.dataset.tab)));
$("report-btn").addEventListener("click", generateReport);

// global search → filter the ATT&CK methodology grid (jumps to it if needed)
let searchTimer = null;
$("global-search").addEventListener("input", (e) => {
  const q = e.target.value.trim().toLowerCase();
  clearTimeout(searchTimer);
  const apply = () => document.querySelectorAll(".tcell").forEach((el) => {
    el.style.display = (!q || el.textContent.toLowerCase().includes(q)) ? "" : "none";
  });
  if ($("tab-methodology").classList.contains("hidden")) {
    switchTab("methodology");
    searchTimer = setTimeout(apply, 350);
  } else {
    apply();
  }
});

// boot: resume session if a token exists
(async () => {
  if (state.token) {
    try { await enterApp(); } catch (_) { clearSession(); }
  }
})();
