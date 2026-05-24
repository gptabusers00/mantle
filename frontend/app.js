// MantleAudit frontend — vanilla JS, no build step.

const $ = (id) => document.getElementById(id);
const statusEl = $("status");
const reportEl = $("report");

async function api(path, opts = {}) {
  const r = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!r.ok) {
    let detail = `HTTP ${r.status}`;
    try {
      const j = await r.json();
      if (j.detail) detail = j.detail;
    } catch (_) {}
    throw new Error(detail);
  }
  return r.json();
}

function setStatus(html, kind = "info") {
  statusEl.classList.remove("hidden");
  statusEl.innerHTML = html;
  statusEl.style.borderColor =
    kind === "error" ? "#5a1620" : kind === "ok" ? "#155a3a" : "#1c2129";
}

function clearStatus() {
  statusEl.classList.add("hidden");
  statusEl.innerHTML = "";
}

function showSpinner(msg) {
  setStatus(`<span class="spinner"></span> ${msg}`);
}

// ---- Tabs ----
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.remove("hidden");
  });
});

// ---- Header mode pill ----
async function loadMode() {
  try {
    const h = await api("/api/health");
    const pill = $("mode-pill");
    pill.classList.remove("hidden");
    pill.textContent = h.mode + (h.llm_configured ? " · LLM live" : " · cached");
    pill.style.background = h.mode === "live" ? "#0e3a26" : "#1c2129";
    pill.style.borderColor = h.mode === "live" ? "#155a3a" : "#2a313a";
    pill.style.color = h.mode === "live" ? "#42d4a8" : "#9ca3af";
  } catch (_) {}
}

// ---- Samples grid ----
async function loadSamples() {
  try {
    const data = await api("/api/samples");
    const grid = $("samples-grid");
    grid.innerHTML = "";
    data.samples.forEach((s) => {
      const card = document.createElement("button");
      card.className =
        "text-left p-4 bg-mantle-bg border border-mantle-line hover:border-mantle-accent rounded-xl transition";
      card.innerHTML = `
        <div class="flex items-start justify-between gap-2">
          <div class="font-semibold">${s.name}</div>
          ${
            s.has_cached_report
              ? '<span class="text-[10px] uppercase tracking-wide text-mantle-accent">cached</span>'
              : ""
          }
        </div>
        <div class="text-sm text-mantle-muted mt-1">${s.description}</div>
      `;
      card.addEventListener("click", () => analyzeSample(s.name));
      grid.appendChild(card);
    });
  } catch (e) {
    setStatus(`Failed to load samples: ${e.message}`, "error");
  }
}

// ---- Analyze flows ----
async function analyzeSample(name) {
  showSpinner(`Analyzing <strong>${name}</strong>…`);
  reportEl.classList.add("hidden");
  try {
    const report = await api("/api/analyze", {
      method: "POST",
      body: JSON.stringify({ sample: name }),
    });
    renderReport(report);
    clearStatus();
  } catch (e) {
    setStatus(`Analyze failed: ${e.message}`, "error");
  }
}

$("analyze-source-btn").addEventListener("click", async () => {
  const source = $("source-input").value.trim();
  if (!source) {
    setStatus("Paste some Solidity source first.", "error");
    return;
  }
  showSpinner("Analyzing pasted source…");
  reportEl.classList.add("hidden");
  try {
    const report = await api("/api/analyze", {
      method: "POST",
      body: JSON.stringify({ source }),
    });
    renderReport(report);
    clearStatus();
  } catch (e) {
    setStatus(`Analyze failed: ${e.message}`, "error");
  }
});

$("analyze-address-btn").addEventListener("click", async () => {
  const addr = $("address-input").value.trim();
  const network = $("network-select").value;
  if (!addr) {
    setStatus("Enter a Mantle contract address.", "error");
    return;
  }
  showSpinner(`Fetching source for <strong>${addr}</strong>…`);
  reportEl.classList.add("hidden");
  try {
    const report = await api("/api/analyze", {
      method: "POST",
      body: JSON.stringify({ address: addr, network }),
    });
    renderReport(report);
    clearStatus();
  } catch (e) {
    setStatus(`Analyze failed: ${e.message}`, "error");
  }
});

// ---- Renderers ----
function badge(text, cls) {
  return `<span class="text-xs font-medium px-2 py-0.5 rounded-md ${cls}">${text}</span>`;
}

function severityBadge(s) {
  return badge(s, `severity-${s}`);
}

function categoryLabel(c) {
  return `<span class="text-[11px] uppercase tracking-wider category-${c}">${c}</span>`;
}

function escapeHtml(s) {
  return (s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function renderReport(r) {
  reportEl.classList.remove("hidden");
  reportEl.innerHTML = "";

  // Summary card
  const summary = document.createElement("section");
  summary.className = "bg-mantle-panel border border-mantle-line rounded-2xl p-6";
  const counts = r.severity_counts || {};
  summary.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-3 mb-3">
      <h2 class="text-xl font-semibold">${escapeHtml(r.source_name)}</h2>
      <div class="flex flex-wrap gap-1">
        ${
          ["Critical", "High", "Medium", "Low", "Informational", "Gas"]
            .filter((k) => (counts[k] || 0) > 0)
            .map((k) => badge(`${k}: ${counts[k]}`, `severity-${k}`))
            .join(" ")
        }
      </div>
    </div>
    <p class="text-mantle-muted text-sm leading-relaxed">${escapeHtml(r.summary)}</p>
    <div class="mt-4 flex flex-wrap gap-2 text-xs text-mantle-muted">
      <span class="px-2 py-1 bg-mantle-bg border border-mantle-line rounded">origin: ${r.source_origin}</span>
      ${r.address ? `<span class="px-2 py-1 bg-mantle-bg border border-mantle-line rounded">address: ${r.address}</span>` : ""}
      ${r.network ? `<span class="px-2 py-1 bg-mantle-bg border border-mantle-line rounded">network: ${r.network}</span>` : ""}
      <span class="px-2 py-1 bg-mantle-bg border border-mantle-line rounded">sha256: ${r.sha256.slice(0,12)}…</span>
      <span class="px-2 py-1 bg-mantle-bg border border-mantle-line rounded">mode: ${r.mode}${r.llm_used ? " · llm" : ""}</span>
    </div>
  `;
  reportEl.appendChild(summary);

  // Gas + Mantle dual card
  const dual = document.createElement("section");
  dual.className = "grid grid-cols-1 md:grid-cols-2 gap-4";
  dual.innerHTML = `
    <div class="bg-mantle-panel border border-mantle-line rounded-2xl p-5">
      <div class="text-sm uppercase tracking-wider text-mantle-muted mb-2">Gas summary</div>
      <div class="text-2xl font-semibold text-mantle-accent">
        ${(r.gas_summary.estimated_savings_per_call || 0).toLocaleString()} gas / call
      </div>
      <div class="text-xs text-mantle-muted mt-1">
        ≈ ${r.gas_summary.estimated_mnt_savings_per_1k_calls.toFixed(6)} MNT saved per 1,000 calls
      </div>
      <div class="text-xs text-mantle-muted mt-3 leading-relaxed">
        ${escapeHtml(r.gas_summary.notes)}
      </div>
    </div>
    <div class="bg-mantle-panel border border-mantle-line rounded-2xl p-5">
      <div class="text-sm uppercase tracking-wider text-mantle-muted mb-2">Mantle profile</div>
      <div class="text-2xl font-semibold ${r.mantle_profile.mantle_specific_findings > 0 ? "text-orange-400" : "text-mantle-accent"}">
        ${r.mantle_profile.mantle_specific_findings} Mantle-specific finding${r.mantle_profile.mantle_specific_findings === 1 ? "" : "s"}
      </div>
      <div class="text-xs text-mantle-muted mt-1">
        Ecosystem token references: ${r.mantle_profile.uses_ecosystem_tokens ? "yes" : "no"}
      </div>
      ${
        (r.mantle_profile.detected_assumptions || []).length
          ? `<ul class="text-xs text-mantle-muted mt-3 list-disc list-inside space-y-1">${
              r.mantle_profile.detected_assumptions.map((a) => `<li>${escapeHtml(a)}</li>`).join("")
            }</ul>`
          : ""
      }
    </div>
  `;
  reportEl.appendChild(dual);

  // Findings
  if (!r.findings.length) {
    const empty = document.createElement("section");
    empty.className = "bg-mantle-panel border border-mantle-line rounded-2xl p-6 text-mantle-muted";
    empty.textContent = "No findings. Static checks passed.";
    reportEl.appendChild(empty);
    return;
  }

  const findingsCard = document.createElement("section");
  findingsCard.className = "bg-mantle-panel border border-mantle-line rounded-2xl p-5 finding-card";
  findingsCard.innerHTML = `<div class="text-sm uppercase tracking-wider text-mantle-muted mb-3">Findings (${r.findings.length})</div>`;

  r.findings.forEach((f, i) => {
    const node = document.createElement("details");
    node.className = "border border-mantle-line rounded-xl mb-2 bg-mantle-bg";
    if (i < 2) node.open = true;
    node.innerHTML = `
      <summary class="p-3 flex items-start gap-3">
        <span class="chev text-mantle-muted">▶</span>
        <div class="flex-1 min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            ${severityBadge(f.severity)}
            ${categoryLabel(f.category)}
            <span class="text-mantle-muted text-xs">${f.id}</span>
            ${f.lines && f.lines.length ? `<span class="text-mantle-muted text-xs">line ${f.lines.join(", ")}</span>` : ""}
          </div>
          <div class="text-sm font-medium mt-1">${escapeHtml(f.title)}</div>
        </div>
      </summary>
      <div class="p-4 border-t border-mantle-line space-y-3 text-sm">
        <div class="text-mantle-text leading-relaxed">${escapeHtml(f.description)}</div>
        ${f.code_snippet ? `<div class="code-block">${escapeHtml(f.code_snippet)}</div>` : ""}
        ${
          f.llm_explanation
            ? `<div class="text-mantle-text leading-relaxed"><div class="text-xs uppercase tracking-wider text-mantle-muted mb-1">Why it matters</div>${escapeHtml(f.llm_explanation)}</div>`
            : ""
        }
        ${
          f.llm_exploit_scenario
            ? `<div class="text-mantle-text leading-relaxed"><div class="text-xs uppercase tracking-wider text-mantle-muted mb-1">Exploit scenario</div>${escapeHtml(f.llm_exploit_scenario)}</div>`
            : ""
        }
        <div>
          <div class="text-xs uppercase tracking-wider text-mantle-muted mb-1">Recommendation</div>
          <div class="text-mantle-text leading-relaxed">${escapeHtml(f.recommendation)}</div>
        </div>
        ${
          f.llm_fix_snippet
            ? `<div><div class="text-xs uppercase tracking-wider text-mantle-muted mb-1">Fix</div><div class="code-block">${escapeHtml(f.llm_fix_snippet)}</div></div>`
            : ""
        }
        ${
          f.estimated_gas_savings
            ? `<div class="text-xs text-mantle-accent">≈ ${f.estimated_gas_savings.toLocaleString()} gas / call saved</div>`
            : ""
        }
        ${
          f.references && f.references.length
            ? `<div class="text-xs text-mantle-muted">refs: ${
                f.references.map((u) => `<a class="underline hover:text-mantle-text" href="${u}" target="_blank">${u.replace(/^https?:\/\//, "")}</a>`).join(" · ")
              }</div>`
            : ""
        }
      </div>
    `;
    findingsCard.appendChild(node);
  });
  reportEl.appendChild(findingsCard);

  reportEl.scrollIntoView({ behavior: "smooth" });
}

// ---- Boot ----
loadMode();
loadSamples();
