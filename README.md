# TrustChain AI

**Explainable. Verifiable. Accountable.**

Self-Auditing AI Decision Intelligence Platform | SpectoV National Hackathon 2026 | SNH-AI-05

## Overview

TrustChain AI is a self-auditing AI prototype for enterprise access-control decisions. It combines calibrated machine learning, evidence provenance, contradiction detection, mandatory security policies, persistent audit traces and outcome-based confidence adaptation. Rather than blindly accepting a model prediction, it can approve, deny or escalate a request for human review.

## Verified results

| Metric | Result |
|---|---:|
| Synthetic dataset | 20,000 records |
| Independent test set | 4,000 records |
| Selected model | Calibrated Logistic Regression |
| Test accuracy | 75.80% |
| ROC-AUC | 80.37% |
| Test F1-score | 59.02% |
| Unsafe approval reduction vs binary ML | 73.33% |
| Automated tests | 130 passed, including 10 browser tests |
| Python statement coverage | 92% |
| HTTP benchmark | 120/120 successful |
| Mean audited HTTP decision latency | 62.35 ms |
| P95 audited HTTP decision latency | 76.62 ms |

## Core features

- Calibrated malicious-event risk prediction with feature sensitivity explanations.
- Evidence provenance, missing information detection and explicit imputation.
- Conflicting security signals and direct source contradiction detection.
- Five mandatory prototype security policies and three-way decisions.
- Interactive evidence graphs and machine-readable decision traces.
- SQLite persistence, SHA-256 hash chaining and checkpoint verification.
- Downloadable JSON audit reports.
- Post-decision outcome feedback, error attribution and Bayesian confidence adaptation.
- Six dashboard modules: Command Center, Decision Lab, Audit Explorer, Adaptive Learning, Model Analytics and Integrity Center.

## System architecture

```mermaid
flowchart TD
    A[Access request] --> B[Evidence intelligence]
    B --> C[Calibrated ML model]
    B --> D[Conflict detection]
    B --> E[Policy enforcement]
    C --> F[Decision orchestrator]
    D --> F
    E --> F
    F --> G[Adaptive confidence]
    G --> H[Approve / Deny / Review]
    H --> I[Evidence graph]
    I --> J[Hash-chained audit ledger]
    J --> K[Outcome feedback]
    K --> L[Error attribution and historical reliability]
    L --> G
```

## Technology stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| Machine learning | Scikit-learn, Pandas, NumPy, Joblib |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript, SVG |
| Audit hashing | SHA-256 |
| Testing | Pytest, Playwright |
| Local WSGI server | Waitress |

## Installation and execution

The development environment was tested on Windows with Python 3.13. From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python serve.py
```

Open http://127.0.0.1:5000 in your browser. The trained model and dataset are expected in the repository. If they are absent, generate and train them with `python ml/generate_dataset.py` and `python ml/train.py` before launching.

## Demonstration

The Decision Lab includes seven presets: normal access, missing telemetry, behavior conflict, identity violation, confidential access without MFA, source contradiction and high-risk access. Inspect the resulting evidence graph, policies, decision rationale and audit record. The source contradiction preset demonstrates why low predicted risk alone is insufficient for automatic approval.

## Scientific evaluation

All three strategies were evaluated on the same 4,000 held-out synthetic events.

| Metric | Binary ML | Threshold only | TrustChain AI |
|---|---:|---:|---:|
| Approved | 2,995 | 1,616 | 1,553 |
| Denied | 1,005 | 367 | 1,035 |
| Human review | 0 | 2,017 | 1,412 |
| Unsafe approvals | 660 | 188 | 176 |
| Malicious-event approval rate | 48.64% | 13.85% | 12.97% |
| Legitimate events denied | 308 | 57 | 413 |
| Automatic decision coverage | 100% | 49.58% | 64.70% |

TrustChain AI reduced unsafe automatic approvals by 73.33% relative to binary ML. Compared with threshold-only decisions, it produced 12 fewer unsafe approvals and 605 fewer review requests, at the cost of additional legitimate-event denials. Review cases are deferred decisions, not correct classifications. Adaptive feedback and database writes were excluded from this comparison.

## Adaptive learning

The system uses a Beta-Bernoulli estimate with a Beta(8,2) prior:

`Reliability = (8 + Correct Predictions) / (10 + Total Outcomes)`

In an isolated simulated experiment, five incorrect outcomes reduced evidence-adjusted confidence from 93.08% to 62.05%, changing a subsequent decision from APPROVE to REVIEW without retraining the underlying model.

## Testing and reproducibility

```powershell
python -m playwright install chromium
python -m pytest tests -v
python -m pytest tests --cov=engine --cov=run --cov-report=term-missing
python benchmark_evaluation.py
python benchmark_http.py
```

Measured reports: [scientific evaluation](reports/evaluation.json) and [HTTP benchmark](reports/http_benchmark.json).

## Limitations

- Training and evaluation data, evidence sources and analyst feedback are simulated.
- Confidence is a heuristic quality score, not a calibrated probability of final-decision correctness.
- Adaptive learning changes confidence, not model weights.
- Error attribution identifies potential contributing factors rather than proven causes.
- Hash chaining is tamper-evident, not tamper-proof; independently trusted checkpoints are required to detect complete history rewriting.
- The application is a local prototype; real deployment requires authentication, authorization, HTTPS and real-world validation.
- HTTP results measure sequential localhost traffic, not production load capacity.

## Future scope

Real enterprise telemetry, authenticated analyst feedback, externally anchored checkpoints, validated confidence calibration, model drift detection and multi-domain decision intelligence.

---

Built for SpectoV National Hackathon 2026.

**Trust every decision. Verify every outcome.**

## Live Cloud Demonstration

TrustChain AI is deployed on Render.

Live Application:
https://trustchain-ai-2r7x.onrender.com

Health Check:
https://trustchain-ai-2r7x.onrender.com/api/health

The application uses password-protected demonstration access.
Credentials are provided privately to authorized evaluators.

The free hosting instance may experience cold starts.
Cloud SQLite records may reset after service restarts.

