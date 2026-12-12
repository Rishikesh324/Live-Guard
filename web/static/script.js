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
            <span class="remove-file" onclick="removeFile(${i})">&times;</span>
        `;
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

let chartInstances = {};

function destroyChart(id) {
    if (chartInstances[id]) {
        chartInstances[id].destroy();
        delete chartInstances[id];
    }
}

function renderCharts(data) {
    renderSeverityChart(data.severity_counts);
    renderOwaspChart(data.owasp_breakdown);
    renderFileChart(data.findings_by_file);
    renderRiskBreakdownChart(data.risk_breakdown);
}

function renderSeverityChart(counts) {
    destroyChart("severityChart");
    const ctx = document.getElementById("severityChart").getContext("2d");
    const labels = Object.keys(counts);
    const values = Object.values(counts);
    const colors = labels.map((l) => SEVERITY_COLORS[l] || "#6b7280");

    chartInstances["severityChart"] = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: labels,
            datasets: [
                {
                    data: values,
                    backgroundColor: colors,
                    borderColor: "#ffffff",
                    borderWidth: 3,
                    hoverOffset: 8,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "65%",
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "#475569",
                        padding: 16,
                        font: { family: "Inter", size: 12, weight: 600 },
                        usePointStyle: true,
                        pointStyle: "rectRounded",
                    },
                },
            },
        },
    });
}

function renderOwaspChart(breakdown) {
    destroyChart("owaspChart");
    const ctx = document.getElementById("owaspChart").getContext("2d");
    const labels = Object.keys(breakdown);
    const values = Object.values(breakdown);

    chartInstances["owaspChart"] = new Chart(ctx, {
        type: "bar",
        data: {
            labels: labels,
            datasets: [
                {
                    label: "Findings",
                    data: values,
                    backgroundColor: "rgba(99, 102, 241, 0.6)",
                    borderColor: "#6366f1",
                    borderWidth: 1,
                    borderRadius: 6,
                    barPercentage: 0.7,
                },
            ],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
            },
            scales: {
                x: {
                    ticks: { color: "#64748b", font: { size: 11 } },
                    grid: { color: "rgba(203, 213, 225, 0.6)" },
                },
                y: {
                    ticks: {
                        color: "#475569",
                        font: { size: 11, family: "Inter" },
                    },
                    grid: { display: false },
                },
            },
        },
    });
}

function renderFileChart(byFile) {
    destroyChart("fileChart");
    const ctx = document.getElementById("fileChart").getContext("2d");
    const labels = Object.keys(byFile);
    const values = labels.map((f) => byFile[f].length);

    const gradient = ctx.createLinearGradient(0, 0, 0, 300);
    gradient.addColorStop(0, "rgba(168, 85, 247, 0.7)");
    gradient.addColorStop(1, "rgba(99, 102, 241, 0.3)");

    chartInstances["fileChart"] = new Chart(ctx, {
        type: "bar",
        data: {
            labels: labels,
            datasets: [
                {
                    label: "Findings",
                    data: values,
                    backgroundColor: gradient,
                    borderColor: "#a855f7",
                    borderWidth: 1,
                    borderRadius: 6,
                    barPercentage: 0.6,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
            },
            scales: {
                x: {
                    ticks: {
                        color: "#475569",
                        font: { size: 11, family: "Inter" },
                    },
                    grid: { display: false },
                },
                y: {
                    ticks: {
                        color: "#64748b",
                        font: { size: 11 },
                        stepSize: 1,
                    },
                    grid: { color: "rgba(203, 213, 225, 0.6)" },
                },
            },
        },
    });
}

function renderRiskBreakdownChart(breakdown) {
    destroyChart("riskChart");
    const ctx = document.getElementById("riskChart").getContext("2d");
    const labels = Object.keys(breakdown);
    const values = Object.values(breakdown);

    chartInstances["riskChart"] = new Chart(ctx, {
        type: "polarArea",
        data: {
            labels: labels,
            datasets: [
                {
                    data: values,
                    backgroundColor: [
                        "rgba(220, 38, 38, 0.5)",
                        "rgba(234, 88, 12, 0.5)",
                        "rgba(202, 138, 4, 0.5)",
                        "rgba(37, 99, 235, 0.5)",
                        "rgba(107, 114, 128, 0.5)",
                        "rgba(168, 85, 247, 0.5)",
                        "rgba(16, 185, 129, 0.5)",
                        "rgba(245, 158, 11, 0.5)",
                        "rgba(99, 102, 241, 0.5)",
                    ],
                    borderColor: "#ffffff",
                    borderWidth: 2,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: "#475569",
                        padding: 12,
                        font: { family: "Inter", size: 10, weight: 500 },
                        usePointStyle: true,
                    },
                },
            },
            scales: {
                r: {
                    ticks: { display: false },
                    grid: { color: "rgba(203, 213, 225, 0.6)" },
                },
            },
        },
    });
}

// ============================================================
// Findings
// ============================================================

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

// Make filterFindings available globally for onclick
window.filterFindings = filterFindings;
window.removeFile = removeFile;
