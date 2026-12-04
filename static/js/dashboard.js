"use strict";

const $ = id => document.getElementById(id);

const escapeHtml = value => String(value ?? "").replace(
    /[&<>"']/g,
    char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]
);

const pct = value => value == null
    ? "N/A"
    : (Number(value) * 100).toFixed(2) + "%";

const num = value => Number(value ?? 0).toFixed(2);
const pretty = value => escapeHtml(JSON.stringify(value, null, 2));

const status = value => {
    const kind = ["APPROVE", "DENY", "REVIEW"].includes(value)
        ? value : "";
    return `<span class="status ${kind}">${escapeHtml(value)}</span>`;
};

let historyRecords = [];
let feedbackRecords = [];
let currentCheckpoint = null;

async function api(path, options = {}) {
    const response = await fetch(path, {
        cache: "no-store",
        ...options
    });

    const body = await response.json().catch(() => ({
        error: "Invalid server response"
    }));

    if (!response.ok) {
        throw new Error(body.error || `HTTP ${response.status}`);
    }

    return body;
}

function post(path, data) {
    return api(path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(data)
    });
}

function notify(message, error = false) {
    const box = $("notification");
    box.hidden = false;
    box.textContent = message;
    box.className = error ? "error" : "";
}

async function busy(button, operation) {
    if (button.disabled) return;

    const original = button.textContent;
    button.disabled = true;
    button.textContent = "Processing...";

    try {
        await operation();
    } catch (error) {
        notify(error.message, true);
    } finally {
        button.disabled = false;
        button.textContent = original;
    }
}

function metric(label, value, hint = "", color = "cyan") {
    return `<div class="metric">
        <small>${escapeHtml(label)}</small>
        <strong class="${color}">${escapeHtml(value)}</strong>
        <small>${escapeHtml(hint)}</small>
    </div>`;
}

function bar(label, value, color = "cyan", display = null) {
    const width = Math.max(0, Math.min(100, Number(value) || 0));

    return `<div class="bar-row">
        <div class="bar-label">
            <span>${escapeHtml(label)}</span>
            <strong>${escapeHtml(display ?? num(value) + "%")}</strong>
        </div>
        <div class="bar-track">
            <div class="bar-fill ${color}"
                 style="width:${width}%"></div>
        </div>
    </div>`;
}

function statRow(label, value) {
    return `<div class="stat-row">
        <span class="muted">${escapeHtml(label)}</span>
        <strong>${escapeHtml(value)}</strong>
    </div>`;
}

function table(headers, rows) {
    return `<div class="table-wrap"><table>
        <thead><tr>${headers.map(h =>
            `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
        <tbody>${rows.map(row =>
            `<tr>${row.map(cell =>
                `<td>${cell}</td>`).join("")}</tr>`).join("")}
        </tbody>
    </table></div>`;
}

function showPage(page) {
    document.querySelectorAll(".page").forEach(el =>
        el.classList.toggle("active", el.id === page)
    );

    document.querySelectorAll(".nav").forEach(el =>
        el.classList.toggle("active", el.dataset.page === page)
    );

    const button = document.querySelector(`.nav[data-page="${page}"]`);

    if (button) {
        $("page-title").textContent =
            button.textContent.trim().replace(/^\d+\s*/, "");
    }

    $("notification").hidden = true;
    window.scrollTo(0, 0);
}

const normal = {
    identity_verified: 1,
    mfa_enabled: 1,
    device_trusted: 1,
    network_risk: 0.05,
    behavior_anomaly: 0.05,
    failed_logins: 0,
    location_change: 0,
    off_hours: 0,
    resource_sensitivity: 1,
    account_age_days: 800,
    session_anomaly: 0.05
};

const features = [
    ["identity_verified", "Identity verified", 0, 1, 1],
    ["mfa_enabled", "MFA enabled", 0, 1, 1],
    ["device_trusted", "Trusted device", 0, 1, 1],
    ["network_risk", "Network risk (0-1)", 0, 1, 0.01],
    ["behavior_anomaly", "Behavior anomaly (0-1)", 0, 1, 0.01],
    ["failed_logins", "Failed login attempts", 0, 20, 1],
    ["location_change", "Location changed", 0, 1, 1],
    ["off_hours", "Outside working hours", 0, 1, 1],
    ["resource_sensitivity", "Resource sensitivity (1-3)", 1, 3, 1],
    ["account_age_days", "Account age (days)", 1, 1500, 1],
    ["session_anomaly", "Session anomaly (0-1)", 0, 1, 0.01]
];

const scenarios = [
    {name: "Normal access", values: normal},
    {name: "Missing telemetry", values: normal, missing: true},
    {name: "Behavior conflict",
        values: {...normal, behavior_anomaly: 0.95}},
    {name: "Identity violation",
        values: {...normal, identity_verified: 0}},
    {name: "Confidential / no MFA",
        values: {...normal, resource_sensitivity: 3, mfa_enabled: 0}},
    {name: "Source contradiction",
        values: normal, conflict: true},
    {name: "High-risk attack",
        values: {
            ...normal,
            identity_verified: 0,
            mfa_enabled: 0,
            device_trusted: 0,
            network_risk: 0.98,
            behavior_anomaly: 0.95,
            failed_logins: 15,
            location_change: 1,
            off_hours: 1,
            resource_sensitivity: 3,
            account_age_days: 2,
            session_anomaly: 0.95
        }}
];

function initializeLab() {
    $("feature-inputs").innerHTML = features.map(
        ([key, label, min, max, step]) => {
            const control = min === 0 && max === 1 && step === 1
                ? `<select id="f-${key}">
                    <option value="1">Yes</option>
                    <option value="0">No</option>
                   </select>`
                : `<input type="number" id="f-${key}"
                      min="${min}" max="${max}" step="${step}" required>`;

            return `<div class="field">
                <label for="f-${key}">${label}</label>
                ${control}
            </div>`;
        }
    ).join("");

    $("presets").innerHTML = scenarios.map((scenario, i) =>
        `<button class="preset" data-preset="${i}">
            ${escapeHtml(scenario.name)}
        </button>`
    ).join("");

    loadScenario(0);
}

function loadScenario(index) {
    const scenario = scenarios[index];
    if (!scenario) return;

    Object.entries(scenario.values).forEach(([key, value]) => {
        $("f-" + key).value = value;
    });

    $("missing-network").checked = Boolean(scenario.missing);
    $("source-conflict").checked = Boolean(scenario.conflict);

    document.querySelectorAll(".preset").forEach(button =>
        button.classList.toggle(
            "active", Number(button.dataset.preset) === index
        )
    );
}

function historyTable(records) {
    if (!records.length) {
        return '<p class="muted">No matching decisions recorded.</p>';
    }

    return table(
        ["Sequence", "Timestamp", "Decision", "ML risk",
         "Confidence", "Conflicts", "Actions"],
        records.map(r => [
            escapeHtml("#" + r.audit.sequence),
            escapeHtml(new Date(r.timestamp).toLocaleString()),
            status(r.decision),
            escapeHtml(num(r.risk_score) + "%"),
            escapeHtml(pct(r.decision_confidence)),
            escapeHtml(r.conflict_count),
            `<button class="action-link"
                 data-inspect="${escapeHtml(r.decision_id)}">
                Inspect
             </button>
             <a class="action-link"
                href="/api/audit/${encodeURIComponent(r.decision_id)}/export">
                JSON
             </a>`
        ])
    );
}

function renderHistory() {
    const filter = $("decision-filter").value;

    const filtered = historyRecords.filter(r =>
        filter === "ALL" || r.decision === filter
    );

    $("audit-history").innerHTML = historyTable(filtered);
    $("recent-decisions").innerHTML =
        historyTable(historyRecords.slice(0, 5));
}

function renderOverview(stats, feedback) {
    $("overview-metrics").innerHTML = [
        metric("Total decisions", stats.total_decisions,
            "Persistent audit records"),
        metric("Audit integrity",
            stats.integrity.valid ? "Valid" : "Failed",
            "Internal SHA-256 verification",
            stats.integrity.valid ? "green" : "red"),
        metric("Human review", stats.decision_counts.REVIEW,
            "Escalated access requests", "amber"),
        metric("Learned reliability",
            pct(feedback.overall_reliability.estimated_reliability),
            feedback.total_feedback + " simulated outcomes", "purple")
    ].join("");

    const total = stats.total_decisions || 1;

    $("decision-distribution").innerHTML = [
        bar("Approved", stats.decision_counts.APPROVE / total * 100,
            "green", stats.decision_counts.APPROVE),
        bar("Denied", stats.decision_counts.DENY / total * 100,
            "red", stats.decision_counts.DENY),
        bar("Human review", stats.decision_counts.REVIEW / total * 100,
            "amber", stats.decision_counts.REVIEW)
    ].join("");

    $("evidence-statistics").innerHTML = [
        statRow("Conflicting evidence", stats.decisions_with_conflicts),
        statRow("Policy overrides", stats.policy_overrides),
        statRow("Missing information", stats.decisions_with_missing_evidence),
        statRow("Mean ML risk", num(stats.average_risk) + "%"),
        statRow("Mean confidence", pct(stats.average_confidence))
    ].join("");
}

function renderGraph(container, graph) {
    container.replaceChildren();

    if (!graph || !graph.nodes || !graph.edges) {
        container.textContent = "Evidence graph unavailable.";
        return;
    }

    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");

    const groups = [
        ["source"],
        ["evidence", "source_report"],
        ["model", "conflict", "policy"],
        ["confidence"],
        ["decision"]
    ];

    const palette = {
        source: "#38bdf8",
        evidence: "#34d399",
        source_report: "#67e8f9",
        model: "#a78bfa",
        conflict: "#fbbf24",
        policy: "#f87171",
        confidence: "#a78bfa",
        decision: "#38bdf8"
    };

    const columns = groups.map(types =>
        graph.nodes.filter(n => types.includes(n.type))
    );

    const maxRows = Math.max(1, ...columns.map(c => c.length));
    const width = 1160;
    const height = Math.max(440, maxRows * 58 + 75);

    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Interactive decision evidence graph");

    function element(tag, attrs) {
        const el = document.createElementNS(ns, tag);
        Object.entries(attrs).forEach(([key, value]) =>
            el.setAttribute(key, String(value))
        );
        return el;
    }

    const positions = new Map();

    columns.forEach((nodes, col) => {
        nodes.forEach((node, row) => {
            positions.set(node.id, {
                x: 15 + col * 232,
                y: 30 + row * 58 +
                    Math.max(0, (maxRows - nodes.length) * 29)
            });
        });
    });

    const defs = element("defs", {});
    const marker = element("marker", {
        id: "graph-arrow-" + graph.decision_id,
        markerWidth: 6, markerHeight: 6,
        refX: 5, refY: 3, orient: "auto"
    });

    marker.append(element("path", {
        d: "M0 0 L6 3 L0 6 Z", fill: "#67839e"
    }));

    defs.append(marker);
    svg.append(defs);

    graph.edges.forEach(edge => {
        const a = positions.get(edge.source);
        const b = positions.get(edge.target);

        if (!a || !b) return;

        const startX = a.x + 200;
        const startY = a.y + 21;
        const endX = b.x;
        const endY = b.y + 21;

        const path = element("path", {
            d: `M${startX} ${startY}
                C${startX + 25} ${startY},
                 ${endX - 25} ${endY},
                 ${endX} ${endY}`,
            stroke: "#67839e",
            "stroke-opacity": .34,
            "stroke-width": 1.2,
            fill: "none",
            "marker-end": `url(#graph-arrow-${graph.decision_id})`
        });

        const title = element("title", {});
        title.textContent = edge.relationship;
        path.append(title);
        svg.append(path);
    });

    const details = document.createElement("pre");
    details.className = "graph-details";
    details.textContent = "Select a node to inspect its evidence.";

    graph.nodes.forEach(node => {
        const p = positions.get(node.id);
        if (!p) return;

        const group = element("g", {
            class: "graph-node",
            tabindex: 0,
            role: "button",
            "aria-label": node.label
        });

        group.append(element("rect", {
            x: p.x, y: p.y,
            width: 200, height: 42,
            rx: 7,
            fill: "#122438",
            stroke: palette[node.type] || "#8ca0ba"
        }));

        const type = element("text", {
            x: p.x + 10, y: p.y + 14,
            fill: palette[node.type] || "#8ca0ba",
            "font-size": 9
        });

        type.textContent = node.type.toUpperCase();
        group.append(type);

        const label = element("text", {
            x: p.x + 10, y: p.y + 30,
            fill: "#e8eff8",
            "font-size": 11
        });

        label.textContent = node.label.length > 29
            ? node.label.slice(0, 27) + "..."
            : node.label;

        group.append(label);

        const title = element("title", {});
        title.textContent = node.label;
        group.append(title);

        function inspectNode() {
            details.textContent = JSON.stringify({
                ...node,
                relationships: graph.edges.filter(e =>
                    e.source === node.id || e.target === node.id
                )
            }, null, 2);
        }

        group.addEventListener("click", inspectNode);
        group.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                inspectNode();
            }
        });

        svg.append(group);
    });

    const wrapper = document.createElement("div");
    wrapper.className = "graph-wrap";
    wrapper.append(svg);

    container.append(wrapper, details);
}

function renderDecision(target, result) {
    const prediction = result.prediction;
    const policies = result.policies;
    const learning = result.adaptive_learning;

    target.hidden = false;

    target.innerHTML = `
        <article class="panel">
            <div class="decision-banner">
                <div>
                    <small class="muted">FINAL AUDITED DECISION</small>
                    <h2 class="${["APPROVE","DENY","REVIEW"].includes(
                        result.decision) ? result.decision : ""}">
                        ${escapeHtml(result.decision)}
                    </h2>
                    <small class="muted">
                        ${escapeHtml(result.decision_id)}
                    </small>
                </div>
                <a class="action-link"
                   href="/api/audit/${encodeURIComponent(
                        result.decision_id)}/export">
                   Download audit JSON
                </a>
            </div>

            <div class="metric-grid">
                ${metric("Malicious risk", num(result.risk_score) + "%",
                    prediction.predicted_class)}
                ${metric("Adjusted confidence",
                    pct(result.decision_confidence),
                    "Heuristic quality score", "purple")}
                ${metric("Evidence completeness",
                    pct(result.evidence_completeness),
                    "Observed versus missing", "green")}
                ${metric("Conflicts", result.conflict_count,
                    policies.violation_count + " policy violations", "amber")}
            </div>

            <h3>Decision rationale</h3>

            ${result.decision_reasons.map(reason =>
                `<div class="reason">${escapeHtml(reason)}</div>`
            ).join("")}
        </article>

        <div class="two-columns">
            <article class="panel">
                <h3>Conflicting evidence</h3>
                ${result.conflicts.length
                    ? result.conflicts.map(c =>
                        `<div class="reason warning">
                            <strong>${escapeHtml(c.type)}</strong><br>
                            ${escapeHtml(c.message)}
                        </div>`
                    ).join("")
                    : '<p class="green">No conflicts detected.</p>'}
            </article>

            <article class="panel">
                <h3>Security policy evaluation</h3>
                ${["passed","violations","unresolved"].flatMap(key =>
                    policies[key].map(p =>
                        `<div class="reason ${
                            key === "violations" ? "danger" :
                            key === "unresolved" ? "warning" : ""}">
                            <strong>${escapeHtml(p.policy_id)}
                                / ${escapeHtml(p.status)}</strong><br>
                            ${escapeHtml(p.description)}
                        </div>`
                    )
                ).join("")}
            </article>
        </div>

        <article class="panel">
            <h3>Evidence provenance</h3>
            ${table(
                ["Feature", "Observed", "Model value",
                 "Source", "Status", "Reliability"],
                result.evidence.map(e => [
                    escapeHtml(e.feature),
                    escapeHtml(e.observed_value ?? "Missing"),
                    escapeHtml(num(e.model_value)),
                    escapeHtml(e.source),
                    escapeHtml(e.status),
                    escapeHtml(pct(e.reliability))
                ])
            )}
            <p class="muted">
                All sources are simulated. Imputed values
                are not actual observations.
            </p>
        </article>

        <article class="panel">
            <h3>Model sensitivity analysis</h3>
            ${prediction.feature_explanations.slice(0, 8).map(e =>
                bar(
                    e.feature.replaceAll("_", " "),
                    Math.abs(e.risk_difference) * 100,
                    e.risk_difference > 0 ? "red" : "green",
                    (e.risk_difference > 0 ? "+" : "") +
                    num(e.risk_difference * 100) + " pp"
                )
            ).join("")}
            <p class="muted">
                Single-feature reference perturbations.
                These are not additive or causal explanations.
            </p>
        </article>

        <article class="panel">
            <h3>Interactive evidence graph</h3>
            <p class="muted">
                ${escapeHtml(result.evidence_graph?.node_count ?? 0)}
                nodes and
                ${escapeHtml(result.evidence_graph?.edge_count ?? 0)}
                relationships. Select a node for details.
            </p>
            <div class="graph-container"></div>
        </article>

        <article class="panel">
            <h3>Adaptive confidence</h3>
            ${learning ? [
                statRow("Base confidence", pct(learning.base_confidence)),
                statRow("Historical reliability",
                    pct(learning.historical_reliability)),
                statRow("Previous feedback count",
                    learning.feedback_count),
                statRow("Adjusted confidence",
                    pct(learning.adjusted_confidence)),
                statRow("Original action", learning.original_decision)
            ].join("") : '<p class="muted">Historical pre-adaptation record.</p>'}
        </article>

        <article class="panel">
            <h3>Machine-readable decision trace</h3>
            ${result.trace.map((step, index) =>
                `<div class="reason">
                    ${index + 1}. ${escapeHtml(step)}
                </div>`
            ).join("")}
            <details>
                <summary>Inspect full audit JSON</summary>
                <pre>${pretty(result)}</pre>
            </details>
            <button class="primary"
                data-feedback-for="${escapeHtml(result.decision_id)}">
                Submit outcome feedback
            </button>
        </article>`;

    renderGraph(
        target.querySelector(".graph-container"),
        result.evidence_graph
    );
}

function renderLearning(stats, records) {
    $("learning-metrics").innerHTML = [
        metric("Recorded outcomes", stats.total_feedback,
            "Simulated analyst feedback"),
        metric("Observed accuracy", pct(stats.observed_accuracy),
            "Feedback sample only", "green"),
        metric("False negatives", stats.false_negatives,
            "Malicious events classified as legitimate", "red"),
        metric("Unsafe approvals", stats.unsafe_approvals,
            "Approved malicious events", "amber")
    ].join("");

    $("reliability-chart").innerHTML = Object.entries(
        stats.class_reliability
    ).map(([name, item]) =>
        bar(name, item.estimated_reliability * 100, "purple") +
        statRow("Outcome count", item.feedback_count)
    ).join("");

    const completed = new Set(records.map(r => r.decision_id));

    const selected = $("feedback-decision").value;

    $("feedback-decision").replaceChildren();

    historyRecords.filter(r => !completed.has(r.decision_id))
        .forEach(r => {
            const option = document.createElement("option");
            option.value = r.decision_id;
            option.textContent =
                `#${r.audit.sequence} - ${r.decision} - ` +
                r.prediction.predicted_class;

            $("feedback-decision").append(option);
        });

    if ([...$("feedback-decision").options].some(
        option => option.value === selected
    )) {
        $("feedback-decision").value = selected;
    }

    $("feedback-button").disabled =
        $("feedback-decision").options.length === 0;

    $("feedback-history").innerHTML = records.length
        ? table(
            ["Decision ID", "Predicted", "Actual", "Error", "Assessment"],
            records.slice().reverse().map(r => [
                escapeHtml(r.decision_id.slice(0, 8)),
                escapeHtml(r.predicted_class),
                escapeHtml(r.actual_outcome),
                escapeHtml(r.error_attribution.error_type),
                escapeHtml(r.action_assessment)
            ])
        ) : '<p class="muted">No outcome feedback yet.</p>';
}

function renderModels(metrics) {
    const test = metrics.test_metrics;

    $("model-metrics").innerHTML = [
        metric("Test accuracy", pct(test.accuracy),
            metrics.selected_model),
        metric("ROC-AUC", pct(test.roc_auc),
            "Held-out synthetic dataset", "green"),
        metric("F1-score", pct(test.f1_score),
            "Malicious-event classification", "purple"),
        metric("Mean inference", num(metrics.mean_inference_ms) + " ms",
            "Model-only prediction latency")
    ].join("");

    $("model-comparison").innerHTML = Object.entries(
        metrics.validation_results
    ).map(([name, m]) => `
        <h4>${escapeHtml(name)}</h4>
        ${bar("Accuracy", m.accuracy * 100)}
        ${bar("ROC-AUC", m.roc_auc * 100, "green")}
        ${bar("Recall", m.recall * 100, "purple")}
        ${statRow("Brier score", m.brier_score.toFixed(4))}
    `).join("");

    const [[tn, fp], [fn, tp]] = test.confusion_matrix;

    $("confusion-matrix").innerHTML = `
        <div class="matrix">
            <div class="matrix-cell green">
                <strong>${tn}</strong>True negatives
            </div>
            <div class="matrix-cell amber">
                <strong>${fp}</strong>False positives
            </div>
            <div class="matrix-cell red">
                <strong>${fn}</strong>False negatives
            </div>
            <div class="matrix-cell green">
                <strong>${tp}</strong>True positives
            </div>
        </div>
        ${statRow("Test precision", pct(test.precision))}
        ${statRow("Test recall", pct(test.recall))}
        ${statRow("Test Brier score", test.brier_score.toFixed(4))}
    `;

    $("dataset-details").innerHTML = [
        statRow("Dataset type", metrics.dataset_type),
        statRow("Dataset records", metrics.dataset_records),
        statRow("Training records", metrics.training_records),
        statRow("Validation records", metrics.validation_records),
        statRow("Independent test records", metrics.test_records),
        statRow("Input features", metrics.features.length),
        statRow("Model selection", metrics.selection_metric),
        statRow("Probability calibration", metrics.calibration_method),
        statRow("P95 model latency",
            num(metrics.p95_inference_ms) + " ms")
    ].join("");
}

function renderIntegrity(result, target = "integrity-result") {
    $(target).innerHTML = `
        <div class="decision-banner">
            <div>
                <small class="muted">VERIFICATION RESULT</small>
                <h2 class="${result.valid ? "green" : "red"}">
                    ${result.valid ? "CHAIN VALID" : "INTEGRITY FAILURE"}
                </h2>
            </div>
            <strong>${escapeHtml(result.total_records)} records</strong>
        </div>
        ${statRow("External checkpoint checked",
            result.external_checkpoint_checked ? "Yes" : "No")}
        ${result.reason
            ? `<div class="reason danger">${escapeHtml(result.reason)}</div>`
            : `<p class="hash">${escapeHtml(result.head_hash)}</p>`}
    `;

    if (target === "integrity-result") {
        currentCheckpoint = result.valid ? result.checkpoint : null;
        $("checkpoint-download").disabled = !currentCheckpoint;
    }
}

function renderChain() {
    $("chain-preview").innerHTML = historyRecords.slice(0, 4)
        .reverse().map(r => `
            <div class="chain-block">
                <strong>
                    Audit #${escapeHtml(r.audit.sequence)}
                    - ${status(r.decision)}
                </strong>
                <small class="muted">Previous hash</small>
                <div class="hash">
                    ${escapeHtml(r.audit.previous_hash)}
                </div>
                <small class="muted">Record hash</small>
                <div class="hash">
                    ${escapeHtml(r.audit.record_hash)}
                </div>
            </div>`
        ).join("");
}

async function refresh() {
    try {
        const [health, stats, history, feedback, outcomes, metrics] =
            await Promise.all([
                api("/api/health"),
                api("/api/audit/statistics"),
                api("/api/audit/history?limit=200"),
                api("/api/feedback/statistics"),
                api("/api/feedback/history"),
                api("/api/model/metrics")
            ]);

        $("system-status").textContent =
            health.status === "online" ? "System operational" : health.status;

        historyRecords = history.records;
        feedbackRecords = outcomes.records;

        renderOverview(stats, feedback);
        renderHistory();
        renderLearning(feedback, feedbackRecords);
        renderModels(metrics);
        renderIntegrity(stats.integrity);
        renderChain();

    } catch (error) {
        $("system-status").textContent = "Data unavailable";
        notify("Refresh failed: " + error.message, true);
    }
}

async function inspectDecision(identifier) {
    showPage("audit");

    try {
        const result = await api(
            "/api/audit/" + encodeURIComponent(identifier)
        );

        renderDecision($("audit-detail"), result);
        $("audit-detail").scrollIntoView({behavior: "smooth"});
    } catch (error) {
        notify(error.message, true);
    }
}

document.addEventListener("click", event => {
    const page = event.target.closest("[data-page], [data-go]");

    if (page) {
        showPage(page.dataset.page || page.dataset.go);
    }

    const preset = event.target.closest("[data-preset]");

    if (preset) {
        loadScenario(Number(preset.dataset.preset));
    }

    const inspect = event.target.closest("[data-inspect]");

    if (inspect) {
        inspectDecision(inspect.dataset.inspect);
    }

    const feedback = event.target.closest("[data-feedback-for]");

    if (feedback) {
        showPage("learning");

        const identifier = feedback.dataset.feedbackFor;

        const exists = [...$("feedback-decision").options]
            .some(option => option.value === identifier);

        if (exists) {
            $("feedback-decision").value = identifier;
        } else {
            notify("This decision already has feedback or is unavailable.");
        }
    }
});

$("decision-form").addEventListener("submit", event => {
    event.preventDefault();

    busy($("analyze-button"), async () => {
        const input = {};

        features.forEach(([key]) => {
            input[key] = Number($("f-" + key).value);
        });

        if ($("missing-network").checked) {
            input.network_risk = null;
        }

        const reports = $("source-conflict").checked
            ? [
                {feature: "device_trusted", source: "Endpoint A", value: 1},
                {feature: "device_trusted", source: "Endpoint B", value: 0}
            ] : [];

        const result = await post("/api/decision", {
            features: input,
            source_reports: reports
        });

        renderDecision($("decision-result"), result);
        notify("Decision generated and stored in the audit ledger.");

        await refresh();
        $("decision-result").scrollIntoView({behavior: "smooth"});
    });
});

$("feedback-form").addEventListener("submit", event => {
    event.preventDefault();

    const identifier = $("feedback-decision").value;

    if (!identifier) {
        notify("Select a decision without existing feedback.", true);
        return;
    }

    busy($("feedback-button"), async () => {
        const result = await post(
            "/api/feedback/" + encodeURIComponent(identifier),
            {
                actual_outcome: $("actual-outcome").value,
                notes: $("feedback-notes").value.trim()
            }
        );

        $("feedback-result").innerHTML = `
            <div class="reason">
                <strong>${escapeHtml(result.action_assessment)}</strong>
                <p>${escapeHtml(result.error_attribution.message)}</p>
            </div>
            <details open>
                <summary>Error attribution</summary>
                <pre>${pretty(result.error_attribution)}</pre>
            </details>`;

        $("feedback-notes").value = "";

        notify("Outcome saved. Future confidence will use updated reliability.");

        await refresh();
    }).finally(() => {
        $("feedback-button").disabled =
            $("feedback-decision").options.length === 0;
    });
});

$("verify-button").addEventListener("click", () =>
    busy($("verify-button"), async () => {
        const result = await api("/api/audit/verify");
        renderIntegrity(result);
        notify(result.valid ? "Audit chain verified." :
            "Audit chain verification failed.", !result.valid);
    })
);

$("verify-checkpoint").addEventListener("click", () =>
    busy($("verify-checkpoint"), async () => {
        const file = $("checkpoint-file").files[0];

        if (!file) throw new Error("Select a checkpoint JSON file.");
        if (file.size > 10000) throw new Error("Checkpoint file too large.");

        const checkpoint = JSON.parse(await file.text());

        const result = await post("/api/audit/verify", checkpoint);

        renderIntegrity(result, "checkpoint-result");
    })
);

$("checkpoint-download").addEventListener("click", () => {
    if (!currentCheckpoint) return;

    const blob = new Blob(
        [JSON.stringify(currentCheckpoint, null, 2)],
        {type: "application/json"}
    );

    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "trustchain-checkpoint.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

$("decision-filter").addEventListener("change", renderHistory);

$("refresh-button").addEventListener("click", () =>
    busy($("refresh-button"), refresh)
);

initializeLab();
refresh();
