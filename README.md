<h1 align="center">SpecTrigger</h1>

<p align="center">
  <strong>Assessing the Downstream Triggerability of Third-Party Library Vulnerabilities<br/>with LLM-Derived Specifications</strong>
</p>

<p align="center">
  Xiaolin Ju &nbsp;·&nbsp; Xinhua Yu &nbsp;·&nbsp; Rongcun Wang &nbsp;·&nbsp; Chang Li &nbsp;·&nbsp; Xiang Chen
</p>

<p align="center">
  <img src="https://img.shields.io/badge/cases-90-1f6feb?style=flat-square" alt="cases" />
  <img src="https://img.shields.io/badge/projects-34-1f6feb?style=flat-square" alt="projects" />
  <img src="https://img.shields.io/badge/CVEs-62-1f6feb?style=flat-square" alt="CVEs" />
  <img src="https://img.shields.io/badge/language-Python%20%7C%20Java-1f6feb?style=flat-square" alt="languages" />
  <img src="https://img.shields.io/badge/accuracy-85.56%25-2da44e?style=flat-square" alt="accuracy" />
</p>

> **TL;DR** — A dependency alert says a library is affected. It does not say the vulnerable behavior can actually be triggered in your project. SpecTrigger has an LLM derive verifiable trigger conditions from advisories and patches, excludes a case only when project evidence refutes a necessary condition, and confirms triggerability only when the fault reproduces in the project's own calling context and disappears against the fixed version.

---

## Why this is not just reachability

Static call-path analysis can miss feasible paths (reflection, dynamic dispatch, incomplete dependency resolution), so path-based screening may discard cases that are in fact triggerable. The example below (CVE-2026-75140 in jsoup, downstream in JeecgBoot) shows the gap: the library selects the XML parser based on the response `Content-Type`, so no explicit XML-parser call appears in application code and a complete static path is not recovered. Path@1-style screening excludes the candidate; a condition-guided dynamic test triggers the fault on 1.22.2 and not on 1.23.2.

<p align="center">
  <img src="figures/Motivation.drawio.png" alt="Motivating example" width="92%" />
</p>

## Approach

SpecTrigger is organised as three modules connected by structured records:

<p align="center">
  <img src="figures/SpecTrigger_framework.drawio.png" alt="SpecTrigger framework" width="100%" />
</p>

| Module | From → To | What it does |
| --- | --- | --- |
| **A · Upstream Trigger Condition Construction** | frozen advisory, patch, metadata → condition card | An LLM extracts verifiable conditions (library entry, input structure, configuration, attacker control, guards). Each decisive condition records its proposition, source quotation, observation channel, probe, and necessity rationale; two independently sampled extractions are cross-checked and consolidated. |
| **B · Downstream Static Verification** | condition card + project snapshot → routing decision | Conditions are checked against dependency, code, configuration, and bytecode evidence and take a three-valued state (satisfied / refuted / unknown). The exclusion gate and Exit review admit a static exclusion only when a *necessary* condition is refuted, so unresolved dependencies or missing paths do not throw candidates away. Routing: Static Exclusion, Dynamic Confirmation, or Dynamic Clarification. |
| **C · Dynamic Confirmation & Attribution-Based Adjudication** | retained candidates → evidence record | Requirements analysis, minimal environment setup, test generation, and iterative repair from execution feedback. A positive requires a reproducible fault anchored to the project's calling context, recurring across repeats, and absent when the same test and input run against the fixed artifact. |

---

## At a glance

| Accuracy | F1 | MCC | vs. strongest baseline |
| :---: | :---: | :---: | :---: |
| **85.56%** | **0.812** | **0.695** | **+5.56 pp accuracy** |
| 77 / 90 cases | 28 / 34 positives found | 49 / 56 negatives cleared | VulEUT: 80.00% |

## Dataset

The corpus contains **90 real-world downstream cases** across **34 open-source projects** and **62 distinct CVEs** (70 Java cases, 20 Python cases). Each case fixes a project snapshot, dependency state, and configuration, and has a reference label tied to concrete evidence.

| Label | Cases | Share |
| --- | :---: | :---: |
| Directly triggerable | 27 | 30.0% |
| Weakly triggerable | 7 | 7.8% |
| A · implementation / input / control-point mismatch | 13 | 14.4% |
| B · disabled capability | 3 | 3.3% |
| C · absent execution path | 25 | 27.8% |
| D · version outside affected range | 15 | 16.7% |

<p align="center">
  <img src="figures/dataset.png" alt="Dataset distribution" width="78%" />
</p>

## Repository layout

```text
SpecTrigger/
├── figures/                  # paper figures: motivation, framework, dataset
├── src/
│   ├── manifest.json         # index of all 90 cases (project, snapshot, component, CVE, versions, label)
│   ├── corpus/               # per-case frozen upstream material: meta.json + upstream.txt
│   ├── cards/                # trigger condition cards from Module A
│   ├── obs/                  # static observations collected by the probes
│   ├── verdicts/             # per-condition three-valued verdicts
│   ├── gate.json             # exit-gate routing output
│   ├── dyn_tasks.json        # dynamic validation task list
│   ├── dyn/                  # runs of the project's existing harness, where one exists
│   ├── dyn_summary.json      # parsed harness results
│   ├── s3b_llm/              # generated reproduction attempts and grading records
│   ├── diff.json             # vulnerable-versus-fixed comparison results
│   ├── report/               # final_table.json (per case) and final_report.json (aggregates)
│   ├── run_all.py            # drives the pipeline end to end
│   └── s2_*.py … s12_*.py    # scan, resolve, judge, gate, tasks, harness, reproduction, diff, report
└── api/                      # placeholder; the model client for LLM stages is supplied externally
```

## Requirements

- **Python 3.12** — most stages use only the standard library; individual generated reproductions may need extra packages.
- **JDK + Maven** — for the Java snapshots and a local `.m2` artifact repository.
- **Soot/SPARK (Java) and PyCG (Python)** — only for the RQ4 path-planning comparison.
- **An LLM backend endpoint** — the paper's default is `deepseek-v4.1-flash`. No API key is stored here.
- Scripts keep paths from the original environment (e.g. `D:\4\...`), so point them at your local snapshot checkout and toolchain first. `python src/run_all.py --list` prints the stage table.

> The full project snapshots and the model client are **not** redistributed in this repository. Each case record and `src/manifest.json` identify the project, snapshot, component, pinned and fixed versions, and CVE so the evidence can be traced independently.

---

## Experimental results

All numbers are measured on the same 90-case corpus (27 directly triggerable, 7 weakly triggerable, 56 negative).

### RQ1 · Effectiveness against baselines

SpecTrigger classifies 77/90 cases, improving accuracy by **5.56 pp** and MCC by **0.108** over the strongest baseline (VulEUT), with the highest precision, recall, and F1.

| System | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 | MCC |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| VulEUT | 27 | 11 | 7 | 45 | 0.800 | 0.711 | 0.794 | 0.750 | 0.587 |
| Jaralyzer | 26 | 17 | 8 | 39 | 0.722 | 0.605 | 0.765 | 0.675 | 0.448 |
| VAScanner | 24 | 16 | 10 | 40 | 0.711 | 0.600 | 0.706 | 0.649 | 0.410 |
| VESTA | 15 | 10 | 19 | 46 | 0.678 | 0.600 | 0.441 | 0.508 | 0.284 |
| **SpecTrigger** | **28** | **7** | **6** | **49** | **0.856** | **0.800** | **0.824** | **0.812** | **0.695** |

### RQ2 · Ablation study

Every individual ablation lowers accuracy (by 2.22–16.67 pp); removing all four lowers it by 31.11 pp. Replacing upstream condition construction with version-range matching raises false positives from 7 to 23, and removing Dynamic Confirmation cuts recall from 82.35% to 35.29%.

| Variant | TP/FP/FN/TN | Accuracy | Drop (pp) | Recall | Specificity | F1 | MCC | Static excl. (false) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| SpecTrigger (full) | 28/7/6/49 | 0.856 | — | 0.824 | 0.875 | 0.812 | 0.695 | 21 (2) |
| w/o Upstream Construction | 29/23/5/33 | 0.689 | 16.67 | 0.853 | 0.589 | 0.674 | 0.434 | 11 (0) |
| w/o Exit review | 21/2/13/54 | 0.833 | 2.22 | 0.618 | 0.964 | 0.737 | 0.647 | 59 (13) |
| w/o Dynamic Confirmation | 12/2/22/54 | 0.733 | 12.22 | 0.353 | 0.964 | 0.500 | 0.424 | 21 (2) |
| w/o Project Anchoring | 27/15/7/41 | 0.756 | 10.00 | 0.794 | 0.732 | 0.711 | 0.511 | 21 (2) |
| w/o All Four | 18/25/16/31 | 0.544 | 31.11 | 0.529 | 0.554 | 0.468 | 0.081 | 11 (0) |

### RQ3 · Impact of LLM backends

Single-backend accuracy ranges from 0.822 to 0.900. Claude Sonnet 4.5 is the strongest single backend (81/90); a five-backend majority vote reaches 0.911. Weakly triggerable cases stay difficult for every backend (at most 4 of 7).

| Backend | Accuracy | FNR | FPR | Precision | Recall | F1 | Direct | Weak |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| deepseek-v4.1-flash | 0.856 | 0.176 | 0.125 | 0.800 | 0.824 | 0.812 | 25/27 | 3/7 |
| deepseek-v4.1-pro | 0.878 | 0.147 | 0.107 | 0.829 | 0.853 | 0.841 | 26/27 | 3/7 |
| Claude Sonnet 4.5 | 0.900 | 0.118 | 0.089 | 0.857 | 0.882 | 0.870 | 27/27 | 3/7 |
| GPT-5 | 0.867 | 0.147 | 0.125 | 0.806 | 0.853 | 0.829 | 26/27 | 3/7 |
| Qwen3-Max | 0.822 | 0.265 | 0.125 | 0.781 | 0.735 | 0.758 | 23/27 | 2/7 |
| Five-backend majority vote | 0.911 | 0.088 | 0.089 | 0.861 | 0.912 | 0.886 | 27/27 | 4/7 |

### RQ4 · Downstream path planning with trigger conditions

Path@1 requires a complete recovered static call path; Path@1+Spec additionally screens with trigger conditions; SpecTrigger keeps candidates even when no complete path is recovered. It finds **six additional positives without a recovered path** (21.43% of its 28 true positives) while holding false positives at 7 — versus Path@1+Spec, two-sided exact McNemar test: *b* = 6, *c* = 0, *p* = 0.03125.

| Configuration | Retained cases | Retained positives | TP (with / without path) | Accuracy | Precision | Recall | F1 | MCC |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Path@1 | 48 | 25/34 | 18 (18 / 0) | 0.722 | 0.667 | 0.529 | 0.590 | 0.390 |
| Path@1+Spec | 44 | 24/34 | 22 (22 / 0) | 0.789 | 0.759 | 0.647 | 0.698 | 0.542 |
| **SpecTrigger** | **69** | **32/34** | **28 (22 / 6)** | **0.856** | **0.800** | **0.824** | **0.812** | **0.695** |

---

<p align="center"><sub>SpecTrigger artifact · 90 cases · 34 projects · 62 CVEs</sub></p>
