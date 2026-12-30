# SpecTrigger: Assessing the Downstream Triggerability of Third-Party Library Vulnerabilities with LLM-Derived Specifications

This repository is the artifact for the paper *SpecTrigger: Assessing the Downstream Triggerability of Third-Party Library Vulnerabilities with LLM-Derived Specifications* (Xiaolin Ju, Xinhua Yu, Rongcun Wang, Chang Li, and Xiang Chen). It contains the condition cards, per-case evidence records, and evaluation scripts behind the reported results.

In short: a dependency alert only says a third-party component is affected; it does not say whether the vulnerable behavior can be triggered in a particular downstream project. SpecTrigger uses an LLM to derive verifiable trigger conditions from advisories and patches, excludes a candidate only when project evidence refutes a necessary condition, and confirms triggerability only when the fault recurs in the project's own calling context and disappears under the same test against the fixed version.

## Approach

![SpecTrigger framework](figures/SpecTrigger_framework.drawio.png)

SpecTrigger is organised as three modules connected by structured records:

- **Module A — Upstream Trigger Condition Construction.** An LLM extracts a structured condition card from the frozen upstream material (advisory, patch, metadata). Each decisive condition records its proposition, source quotation, observation channel, probe, and necessity rationale; two independently sampled extractions are cross-checked and consolidated.
- **Module B — Downstream Static Verification.** Each condition is checked against downstream dependency, code, configuration, and bytecode evidence and receives a three-valued state (satisfied, refuted, unknown). The exclusion gate and Exit review only admit a static exclusion supported by a refuted *necessary* condition, so unresolved dependencies or missing call paths do not discard candidates; the aggregate value routes each case to Static Exclusion, Dynamic Confirmation, or Dynamic Clarification.
- **Module C — Dynamic Confirmation and Attribution-Based Adjudication.** Retained candidates go through requirements analysis, minimal environment setup, test generation, and iterative repair driven by execution feedback. A positive prediction requires a reproducible fault that is anchored to the project's own calling context and absent when the same input is replayed against the fixed version.

## Dataset and evidence records

The evaluation corpus has **90 downstream cases** spanning **34 real-world open-source projects** and **62 distinct CVEs** (70 Java cases, 20 Python cases). Labels: 34 positive (27 directly triggerable, 7 weakly triggerable) and 56 negative (13 implementation/input/control-point mismatch, 3 disabled capability, 25 absent execution path, 15 version outside the affected range).

The full project snapshots and the model client are not redistributed here. Each case directory and record identifies the project, table snapshot, component, pinned and fixed versions, and CVE; see `src/manifest.json` for the complete index, including the local snapshot path used in the original runs.

| Path | Contents |
| --- | --- |
| `figures/` | Paper figures: framework, motivating example, dataset overview |
| `src/manifest.json` | Index of the 90 cases (project, snapshot, component, CVE, pinned/fixed version, label) |
| `src/corpus/` | Per-case frozen upstream material: `meta.json` and `upstream.txt` |
| `src/cards/` | Per-case trigger condition cards produced by Module A |
| `src/obs/` | Per-case static observations collected by the probes |
| `src/verdicts/` | Per-condition three-valued verdicts |
| `src/gate.json`, `src/dyn_tasks.json` | Exit-gate output and the dynamic validation task list |
| `src/dyn/`, `src/dyn_summary.json` | Runs of the project's existing harness where one is available, and parsed results |
| `src/s3b_llm/` | Generated reproduction attempts and grading records for each dynamic task |
| `src/diff.json` | Vulnerable-versus-fixed differential comparison results |
| `src/report/` | Final per-case table (`final_table.json`) and aggregate metrics (`final_report.json`) |
| `src/*.py` | Pipeline stages: static scan, dependency resolution, three-valued judging, exit gate, task selection, harness execution, reproduction generation, differential comparison, report generation; `run_all.py` drives them in order |
| `api/` | Placeholder directory; the model client used for the LLM stages is supplied externally |

## Requirements

- Python 3.12 (standard library only for most stages; the generated reproductions may require additional packages for individual cases).
- JDK and Maven for the Java snapshots; a local Maven repository (`.m2`) for resolving and running available artifacts.
- Soot/SPARK (Java) and PyCG (Python) only for the RQ4 path-planning comparison.
- An LLM backend endpoint for the LLM stages (the paper's default is deepseek-v4.1-flash). No API key is stored in this repository.
- The scripts preserve paths from the original environment (for example `D:\4\...` in configuration lines), so they need to be pointed at your local checkout of the snapshots and toolchain before running. `python src/run_all.py --list` prints the stage table.

## About the experimental results in the paper

All numbers below are measured on the same 90-case corpus.

### RQ1 — Effectiveness against baselines

SpecTrigger correctly classifies 77/90 cases, improving accuracy by 5.56 percentage points and MCC by 0.108 over the strongest baseline (VulEUT).

| System | TP | FP | FN | TN | Acc. | Prec. | Rec. | F1 | MCC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| VulEUT | 27 | 11 | 7 | 45 | 0.800 | 0.711 | 0.794 | 0.750 | 0.587 |
| Jaralyzer | 26 | 17 | 8 | 39 | 0.722 | 0.605 | 0.765 | 0.675 | 0.448 |
| VAScanner | 24 | 16 | 10 | 40 | 0.711 | 0.600 | 0.706 | 0.649 | 0.410 |
| VESTA | 15 | 10 | 19 | 46 | 0.678 | 0.600 | 0.441 | 0.508 | 0.284 |
| **SpecTrigger** | **28** | **7** | **6** | **49** | **0.856** | **0.800** | **0.824** | **0.812** | **0.695** |

### RQ2 — Ablation study

Each individual ablation reduces accuracy by 2.22–16.67 percentage points; removing all four components reduces accuracy by 31.11 points. Replacing upstream condition construction with version-range matching raises false positives from 7 to 23; removing Dynamic Confirmation cuts recall from 82.35% to 35.29%.

| Variant | TP/FP/FN/TN | Acc. | Acc. drop (pp) | Rec. | Spec. | F1 | MCC | Static excl. (false) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SpecTrigger (full) | 28/7/6/49 | 0.856 | — | 0.824 | 0.875 | 0.812 | 0.695 | 21 (2) |
| w/o Upstream Construction | 29/23/5/33 | 0.689 | 16.67 | 0.853 | 0.589 | 0.674 | 0.434 | 11 (0) |
| w/o Exit review | 21/2/13/54 | 0.833 | 2.22 | 0.618 | 0.964 | 0.737 | 0.647 | 59 (13) |
| w/o Dynamic Confirmation | 12/2/22/54 | 0.733 | 12.22 | 0.353 | 0.964 | 0.500 | 0.424 | 21 (2) |
| w/o Project Anchoring | 27/15/7/41 | 0.756 | 10.00 | 0.794 | 0.732 | 0.711 | 0.511 | 21 (2) |
| w/o All Four | 18/25/16/31 | 0.544 | 31.11 | 0.529 | 0.554 | 0.468 | 0.081 | 11 (0) |

### RQ3 — Impact of LLM backends

Single-backend accuracy ranges from 0.822 to 0.900. Claude Sonnet 4.5 is the strongest single backend (81/90); the five-backend majority vote reaches 0.911. Weakly triggerable cases remain hard for every backend (at most 4 of 7).

| Backend | Acc. | FNR | FPR | Prec. | Rec. | F1 | Direct | Weak |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| deepseek-v4.1-flash | 0.856 | 0.176 | 0.125 | 0.800 | 0.824 | 0.812 | 25/27 | 3/7 |
| deepseek-v4.1-pro | 0.878 | 0.147 | 0.107 | 0.829 | 0.853 | 0.841 | 26/27 | 3/7 |
| Claude Sonnet 4.5 | 0.900 | 0.118 | 0.089 | 0.857 | 0.882 | 0.870 | 27/27 | 3/7 |
| GPT-5 | 0.867 | 0.147 | 0.125 | 0.806 | 0.853 | 0.829 | 26/27 | 3/7 |
| Qwen3-Max | 0.822 | 0.265 | 0.125 | 0.781 | 0.735 | 0.758 | 23/27 | 2/7 |
| Five-backend majority vote | 0.911 | 0.088 | 0.089 | 0.861 | 0.912 | 0.886 | 27/27 | 4/7 |

### RQ4 — Downstream path planning with trigger conditions

Path@1 requires a complete recovered static call path; Path@1+Spec additionally uses the trigger conditions; SpecTrigger keeps candidates even without a recovered complete path. SpecTrigger identifies six additional positives without a recovered path (21.43% of its 28 true positives) while holding false positives at 7 (two-sided exact McNemar test, b = 6, c = 0, p = 0.03125).

| Configuration | Retained cases | Retained positives | TP (with path / without) | Acc. | Prec. | Rec. | F1 | MCC |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Path@1 | 48 | 25/34 | 18 (18 / 0) | 0.722 | 0.667 | 0.529 | 0.590 | 0.390 |
| Path@1+Spec | 44 | 24/34 | 22 (22 / 0) | 0.789 | 0.759 | 0.647 | 0.698 | 0.542 |
| **SpecTrigger** | **69** | **32/34** | **28 (22 / 6)** | **0.856** | **0.800** | **0.824** | **0.812** | **0.695** |
