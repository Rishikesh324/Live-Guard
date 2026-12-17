/**
 * LLM-SAST Web Dashboard — Client-Side Logic
 *
 * Handles file uploads, API calls, chart rendering, and results display.
 */

// ============================================================
// State
// ============================================================
let selectedFiles = [];

// ============================================================
// DOM Elements
// ============================================================
const uploadZone = document.getElementById("upload-zone");
const fileInput = document.getElementById("file-input");
const fileList = document.getElementById("file-list");
const scanBtn = document.getElementById("scan-btn");
const loadingOverlay = document.getElementById("loading-overlay");
const resultsSection = document.getElementById("results-section");
const errorBanner = document.getElementById("error-banner");
const codeInput = document.getElementById("code-input");

// ============================================================
// Severity Colors
// ============================================================
const SEVERITY_COLORS = {
    CRITICAL: "#dc2626",
    HIGH: "#ea580c",
    MEDIUM: "#ca8a04",
    LOW: "#2563eb",
    INFO: "#6b7280",
};

const SCORE_COLORS = [
    { max: 20, color: "#dc2626" },
    { max: 40, color: "#ea580c" },
    { max: 60, color: "#ca8a04" },
    { max: 80, color: "#22c55e" },
    { max: 100, color: "#10b981" },
];

// ============================================================
// File Upload
// ============================================================

// Drag and drop
uploadZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadZone.classList.add("drag-over");
});

uploadZone.addEventListener("dragleave", () => {
    uploadZone.classList.remove("drag-over");
});

uploadZone.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadZone.classList.remove("drag-over");
    const files = Array.from(e.dataTransfer.files).filter((f) =>
        f.name.toLowerCase().endsWith(".py")
    );
    addFiles(files);
});

// Click to browse
uploadZone.addEventListener("click", () => {
    fileInput.click();
});

fileInput.addEventListener("change", () => {
    const files = Array.from(fileInput.files).filter((f) =>
        f.name.toLowerCase().endsWith(".py")
    );
    addFiles(files);
    fileInput.value = "";
});

function addFiles(files) {
    for (const file of files) {
        // Avoid duplicates by name
        if (!selectedFiles.some((f) => f.name === file.name)) {
            selectedFiles.push(file);
        }
    }
    renderFileList();
}

function removeFile(index) {
    selectedFiles.splice(index, 1);
    renderFileList();
}

function renderFileList() {
    fileList.innerHTML = "";
    selectedFiles.forEach((file, i) => {
        const tag = document.createElement("div");
        tag.className = "file-tag";
        tag.innerHTML = `
            <span>&#128196; ${escapeHtml(file.name)}</span>
            <button type="button" class="remove-file" aria-label="Remove file">&times;</button>
        `;
        tag.querySelector(".remove-file").addEventListener("click", () => removeFile(i));
        fileList.appendChild(tag);
    });
    scanBtn.disabled = selectedFiles.length === 0 && codeInput.value.trim().length === 0;
}

codeInput.addEventListener("input", renderFileList);

// ============================================================
// Scan
// ============================================================

scanBtn.addEventListener("click", performScan);

async function performScan() {
    if (selectedFiles.length === 0 && codeInput.value.trim().length === 0) return;

    // Hide previous results/errors
    resultsSection.classList.remove("active");
    errorBanner.classList.remove("active");
    loadingOverlay.classList.add("active");
    scanBtn.disabled = true;

    // Build FormData
    const formData = new FormData();
    if (codeInput.value.trim()) {
        formData.append("code", codeInput.value);
    }
    for (const file of selectedFiles) {
        formData.append("files", file);
    }

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            body: formData,
        });

        const data = await response.json();

        if (!response.ok || data.error) {
            showError(data.error || "An unknown error occurred.");
            return;
        }

        displayResults(data);
    } catch (err) {
        showError("Network error: " + err.message);
    } finally {
        loadingOverlay.classList.remove("active");
        scanBtn.disabled = false;
    }
}

function showError(message) {
    errorBanner.textContent = message;
    errorBanner.classList.add("active");
}

// ============================================================
// Display Results
// ============================================================

function displayResults(data) {
    renderScoreGauge(data.risk_assessment);
    renderSummaryCards(data);
    renderCharts(data);
    renderFindings(data.correlated_findings);
    resultsSection.classList.add("active");

    // Scroll to results
    resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ============================================================
// Score Gauge
// ============================================================

function getScoreColor(score) {
    for (const item of SCORE_COLORS) {
        if (score <= item.max) return item.color;
    }
    return "#10b981";
}

function renderScoreGauge(risk) {
    const score = risk.project_score;
    const color = getScoreColor(score);
    const radius = 65;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - score / 100);

    // SVG gauge
    document.getElementById("gauge-fill").setAttribute("stroke", color);
    document.getElementById("gauge-fill").setAttribute(
        "stroke-dasharray",
        circumference.toFixed(1)
    );
    // Start fully hidden, animate in
    const gaugeFill = document.getElementById("gauge-fill");
    gaugeFill.style.strokeDashoffset = circumference;
    requestAnimationFrame(() => {
        requestAnimationFrame(() => {
            gaugeFill.style.strokeDashoffset = offset.toFixed(1);
        });
    });

    // Score text
    const scoreEl = document.getElementById("gauge-score");
    scoreEl.textContent = score;
    scoreEl.style.color = color;

    // Risk badge
    const badgeEl = document.getElementById("risk-badge");
    badgeEl.textContent = risk.risk_level;
    badgeEl.style.background = color;

    // Executive summary
    document.getElementById("executive-summary").textContent =
        risk.executive_summary;

    // Dedup badge
    const dedupEl = document.getElementById("dedup-badge");
    if (risk.duplicates_removed > 0) {
        dedupEl.style.display = "inline-flex";
        dedupEl.textContent = `${risk.duplicates_removed} duplicate(s) consolidated`;
    } else {
        dedupEl.style.display = "none";
    }
}

// ============================================================
// Summary Cards
// ============================================================

function renderSummaryCards(data) {
    const meta = data.scan_metadata;
    const sev = data.severity_counts;

    document.getElementById("card-files").textContent = meta.files_scanned;
    document.getElementById("card-findings").textContent = meta.total_findings;
    document.getElementById("card-correlated").textContent =
        data.risk_assessment.total_correlated;
    document.getElementById("card-duration").textContent =
        meta.duration_seconds.toFixed(2) + "s";

    // Color the findings card
    const findingsCard = document.getElementById("card-findings");
    if (meta.total_findings === 0) {
        findingsCard.style.color = "#22c55e";
    } else if (meta.total_findings > 10) {
        findingsCard.style.color = "#dc2626";
    } else {
        findingsCard.style.color = "#ca8a04";
    }
}

// ============================================================
// Charts
// ============================================================

function renderCharts(data) {
    const files = Object.entries(data.findings_by_file).map(([name, items]) => [name, items.length]);
    renderBars("severityChart", Object.entries(data.severity_counts));
    renderBars("owaspChart", Object.entries(data.owasp_breakdown));
    renderBars("fileChart", files);
    renderBars("riskChart", Object.entries(data.risk_breakdown));
}

function renderBars(id, entries) {
    const container = document.getElementById(id);
    container.replaceChildren();
    const max = Math.max(1, ...entries.map(([, value]) => value));
    if (!entries.length) container.textContent = "No matches";
    for (const [label, value] of entries.sort((a, b) => b[1] - a[1])) {
        const row = document.createElement("div");
        const name = document.createElement("span");
        const count = document.createElement("strong");
        const bar = document.createElement("div");
        name.textContent = label;
        count.textContent = value;
        bar.className = "result-bar";
        bar.style.width = String(value / max * 100) + "%";
        bar.style.background = SEVERITY_COLORS[label] || "#4f46e5";
        row.append(name, count, bar);
        container.append(row);
    }
}

document.querySelectorAll(".filter-btn").forEach(button => {
    button.addEventListener("click", () => filterFindings(button.dataset.filter));
});

let allFindings = [];
let activeFilter = "ALL";

function renderFindings(findings) {
    allFindings = findings;
    activeFilter = "ALL";
    updateFilterButtons();
    renderFindingCards(findings);
    document.getElementById("findings-count").textContent = findings.length;
}

function filterFindings(severity) {
    activeFilter = severity;
    updateFilterButtons();
    const filtered =
        severity === "ALL"
            ? allFindings
            : allFindings.filter((f) => f.severity === severity);
    renderFindingCards(filtered);
}

function updateFilterButtons() {
    document.querySelectorAll(".filter-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.filter === activeFilter);
    });
}

function renderFindingCards(findings) {
    const container = document.getElementById("findings-container");
    if (findings.length === 0) {
        container.innerHTML =
            '<p style="text-align:center;color:var(--text-muted);padding:2rem;">No findings match the selected filter.</p>';
        return;
    }

    container.innerHTML = findings
        .map((f, i) => {
            const color = SEVERITY_COLORS[f.severity] || "#6b7280";
            const confPct = Math.round(f.confidence * 100);
            const confColor = getScoreColor(confPct);
            const snippet = f.code_snippet
                ? `<div class="code-snippet">${escapeHtml(f.code_snippet)}</div>`
                : "";

            return `
            <div class="finding-card" style="border-left-color:${color};">
                <div class="finding-top">
                    <span class="finding-title">#${i + 1} ${escapeHtml(f.vulnerability)}</span>
                    <span class="severity-badge" style="background:${color};">${f.severity}</span>
                </div>
                <dl class="finding-meta">
                    <dt>Rule</dt><dd>${escapeHtml(f.rule_id)}</dd>
                    <dt>File</dt><dd>${escapeHtml(f.filename)}:${f.line_number}</dd>
                    <dt>OWASP</dt><dd>${escapeHtml(f.owasp_category)}</dd>
                    <dt>Legacy</dt><dd>${escapeHtml(f.owasp_category_2025)}</dd>
                    <dt>Description</dt><dd>${escapeHtml(f.description)}</dd>
                </dl>
                ${snippet}
                <div class="recommendation">${escapeHtml(f.recommendation)}</div>
                <div class="confidence-bar">
                    <span class="confidence-label">Confidence: ${confPct}%</span>
                    <div class="confidence-track">
                        <div class="confidence-fill" style="width:${confPct}%;background:${confColor};"></div>
                    </div>
                    ${f.duplicate_count > 1 ? `<span class="confidence-label">(${f.duplicate_count} merged)</span>` : ""}
                </div>
            </div>`;
        })
        .join("");
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
