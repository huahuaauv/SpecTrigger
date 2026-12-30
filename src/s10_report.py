"""S10 - decision layer.

Three questions are answered in a fixed order, and the order is the design:

  1. What did the static layer conclude, AFTER the exit gate?  The gate exists because a
     zero-hit probe is not an exclusion when the library is demonstrably used by the
     project; such an entry is not excluded, it is undecided.

  2. What did the dynamic layer observe, and is that observation allowed to speak?
     A dynamic run only speaks for the project when it is ANCHORED: either the project
     ships a harness that was executed, or the case was built by replaying a call site
     that really exists in the project.  A case invented from the advisory alone
     ("discover") may raise a suspicion but may not overturn an exclusion, and an
     unanchored clean run may not overturn a static finding either.

  3. Does the observation survive the differential control?  We run the very same
     program against the fixed artifact.  If the same token comes back, the effect is
     not version specific - it is a JNI fallback, a scanner quirk, or the program's own
     allocation - so the observation is VOID and must not overturn anything.  If the
     affected side stops reproducing at all, that is a weaker signal: it says the run
     is unstable, not that the effect is spurious.  When that failed rerun never reached
     the library (no-result, no-evidence) the question is left unanswered and the
     observation stands, unconfirmed; only a rerun that genuinely exercised the library
     and came back clean voids it.  The control is one-sided on purpose: it can revoke
     an observation, never create one.  A library-level case that happens to be clean on
     the fixed artifact is still a library-level case.

     One more reading rule, applied before any of the above: an attempt only counts as
     clean when the program itself did not report a setup failure.  A run that ends in
     NoClassDefFoundError or a reflective lookup that found no such method has printed
     NO_FAULT because the case never executed, not because the library handled it.

Precedence, therefore: anchored dynamic > static layer > unanchored dynamic.

Everything the tool emits is one of "exploitable" or "not_exploitable"; "not exploitable"
means "this pipeline found no confirmed exploitable path", not a claim of safety.
"""
import json, os, re, sys
from collections import Counter

ROOT = os.environ.get("RUNROOT") or r"D:\4\src"
OUT = os.environ.get("REPORT_OUT") or os.path.join(ROOT, "report")

FAULT = {"MEMORY_AMPLIFIED", "STACK_EXHAUSTED", "HEAP_EXHAUSTED", "SLOW_QUADRATIC",
         "PICKLE_EXECUTED", "ARBITRARY_CLASS_INSTANTIATED", "JNDI_LOOKUP_ATTEMPTED",
         "SOCKET_FACTORY_INSTANTIATED", "ACCEPTED_NON_CRLF_CHUNK_FOOTER",
         "LIMIT_BYPASSED", "INJECTION_ACCEPTED", "RESOURCE_EXHAUSTED"}
CLEAN = {"NO_FAULT", "BLOCKED_BY_LIBRARY", "REJECTED_BY_LIBRARY",
         "LIMIT_ENFORCED", "PATCHED_BEHAVIOUR", "PARSER_REJECTED"}

# The differential control can revoke an observation for two different reasons, and they
# do not carry the same information.  "refuted" means the same effect came back on the
# fixed artifact, so the program measures something that is not version specific: the
# observation is void.  "flaky" only means the affected side did not reproduce this time;
# if that rerun did not even reach the library (no-result, no-evidence) the observation
# has not been answered at all, and the honest reading is "undetermined", not "void".
VOID_DIFF = {"refuted", "flaky"}


# Attempts recorded before the reader was tightened still carry grade="clean" on runs
# that never reached the library.  Re-check the stored transcript here as well, so the
# decision layer reads old and new evidence by the same rule.
SETUP_FAILURE = re.compile(
    r"SETUP_FAILURE=|HARNESS_ERROR=|NoClassDefFoundError|ClassNotFoundException|"
    r"Could not initialize class|ExceptionInInitializerError|UnsatisfiedLinkError|"
    r"NoSuchMethodException|NoSuchFieldException|BUILDER_LOOKUP_FAILED|"
    r"ENC_CLIENT_UNAVAILABLE|InvocationTargetException|[A-Z_]{4,}_UNAVAILABLE=")


def clean_token(a):
    """The clean token of an attempt, or "" when the attempt is not evidence."""
    if a.get("grade") != "clean":
        return ""
    tok = a.get("token") or ""
    if tok == "NO_FAULT" and SETUP_FAILURE.search(a.get("stdout") or ""):
        return ""
    if tok == "PARSER_REJECTED":
        return ""
    return tok


def jload(p, default=None):
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def norm_label(t):
    return "exploitable" if str(t).startswith("exploitable") else "not_exploitable"


def dyn_of(eid, tasks, s3b, harness, diff):
    """(fired, kind, token, anchored, note) - fired None means 'no usable observation'."""
    d = diff.get(eid) or {}
    dv = d.get("verdict")
    if eid in harness:
        h = harness[eid]
        fired = bool(h.get("measured_trigger"))
        tok = ""
        for c in h.get("cells") or []:
            tok = tok or (c.get("obs") or "")
        return fired, "harness", tok, True, "the project's own harness was executed"

    s = s3b.get(eid) or {}
    v = s.get("verdict")
    t = tasks.get(eid) or {}
    nuse = len(t.get("usages") or [])
    mode = t.get("mode")
    anchored = bool(mode == "replay" and nuse > 0)
    note = "call site replayed from the project" if anchored else "library-level case, no project call site"

    if v == "triggered":
        fired, kind, tok = True, "s3b", s.get("token") or ""
    elif v == "not-triggered":
        fired, kind, tok = None, "s3b", ""
        for a in reversed(s.get("attempts") or []):
            ct = clean_token(a)
            if ct:
                fired, tok = False, ct
                break
        if fired is None:
            note = "every clean reading was disowned by its own program; no evidence"
    else:
        fired, kind, tok = None, "s3b:" + str(v), s.get("token") or ""

    if dv == "flaky" and fired is not None and (d.get("repro_kind") or "") != "clean":
        note = ("the differential rerun did not reproduce and did not reach the library "
                "(%s), so the observation stands unconfirmed" % (d.get("repro_kind") or "?"))
        dv = None          # unanswered, not revoked
    if dv in VOID_DIFF and fired is not None:
        note = "voided by the differential control (%s): %s" % (dv, d.get("why") or "")
        return None, kind, tok, False, note
    if dv == "confirmed":
        note = note + "; corroborated on the fixed artifact (%s)" % d.get("fixed_version")
    return fired, kind, tok, anchored, note


def decide(base, fired, anchored):
    """Precedence: anchored dynamic > static layer > unanchored dynamic."""
    if fired is True and anchored:
        return "exploitable", "anchored-fault"
    if fired is False and anchored and base == "exploitable":
        return "not_exploitable", "anchored-clean"
    if fired is True:
        if base == "exploitable":
            return "exploitable", "static+unanchored-fault"
        return "not_exploitable", "unanchored-fault-gated"
    if fired is False and not anchored and base == "exploitable":
        return "exploitable", "static-over-unanchored-clean"
    if base == "exploitable":
        return "exploitable", "static-direct"
    return "not_exploitable", "static-no-finding"


def main():
    os.makedirs(OUT, exist_ok=True)
    man = jload(os.path.join(ROOT, "manifest.json"), {})
    if isinstance(man, list):
        man = {m["id"]: m for m in man}
    gate = jload(os.path.join(ROOT, "gate.json"), {})
    verds = {}
    vdir = os.path.join(ROOT, "verdicts")
    if os.path.isdir(vdir):
        for f in os.listdir(vdir):
            if f.endswith(".verdict.json"):
                verds[f[:-len(".verdict.json")]] = jload(os.path.join(vdir, f), {})
    harness = jload(os.path.join(ROOT, "dyn_summary.json"), {}) or {}
    tasks = jload(os.path.join(ROOT, "dyn_tasks.json"), []) or []
    tmap = {t["eid"]: t for t in tasks} if isinstance(tasks, list) else tasks
    diff = jload(os.path.join(ROOT, "diff.json"), {}) or {}
    s3b = {}
    sdir = os.path.join(ROOT, "s3b_llm")
    if os.path.isdir(sdir):
        for f in os.listdir(sdir):
            if f.endswith(".s3b.json"):
                rec = jload(os.path.join(sdir, f), {})
                if rec.get("eid"):
                    s3b[rec["eid"]] = rec

    rows = []
    for eid, m in sorted(man.items()):
        g = gate.get(eid) or {}
        base = g.get("verdict") or (verds.get(eid) or {}).get("verdict") or "suspend"
        fired, kind, tok, anchored, note = dyn_of(eid, tmap, s3b, harness, diff)
        final, basis = decide(base, fired, anchored)
        rows.append({
            "id": eid, "label": norm_label(m.get("type")), "label_raw": m.get("type"),
            "cve": m.get("cve"), "component": m.get("component"),
            "static_verdict": (verds.get(eid) or {}).get("verdict"),
            "gate_path": g.get("path"), "gate_verdict": base,
            "gate_reason": g.get("gate_reason"),
            "dyn_kind": kind, "dyn_fired": fired, "dyn_token": tok,
            "dyn_anchored": anchored, "dyn_note": note,
            "diff_verdict": (diff.get(eid) or {}).get("verdict"),
            "diff_fixed": (diff.get(eid) or {}).get("fixed_version"),
            "final": final, "final_basis": basis,
        })

    pos = [r for r in rows if r["label"] == "exploitable"]
    neg = [r for r in rows if r["label"] != "exploitable"]
    tp = sum(1 for r in pos if r["final"] == "exploitable")
    fn = len(pos) - tp
    fp = sum(1 for r in neg if r["final"] == "exploitable")
    tn = len(neg) - fp
    n = len(rows)
    acc = (tp + tn) / n
    sens = tp / len(pos) if pos else 0.0
    spec = tn / len(neg) if neg else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * prec * sens / (prec + sens) if (prec + sens) else 0.0
    bal = (sens + spec) / 2
    d = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = ((tp * tn - fp * fn) / (d ** 0.5)) if d else 0.0
    m1 = sum(1 for r in pos if r["final"] == "not_exploitable") / len(pos)
    m2 = sum(1 for r in neg if r["final"] == "not_exploitable") / len(neg)

    rep = {"n": n, "pos": len(pos), "neg": len(neg), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
           "accuracy": round(acc, 4), "sensitivity": round(sens, 4), "specificity": round(spec, 4),
           "precision": round(prec, 4), "f1": round(f1, 4), "balanced_accuracy": round(bal, 4),
           "mcc": round(mcc, 4), "M1_false_exclusion": round(m1, 4),
           "M2_exclusion_precision": round(m2, 4),
           "final_mix": dict(Counter(r["final"] for r in rows)),
           "basis_mix": dict(Counter(r["final_basis"] for r in rows)),
           "gate_mix": dict(Counter(r["gate_verdict"] for r in rows)),
           "path_mix": dict(Counter(r["gate_path"] for r in rows)),
           "diff_mix": dict(Counter(r["diff_verdict"] for r in rows)),
           "anchored_n": sum(1 for r in rows if r["dyn_anchored"]),
           "measured_n": sum(1 for r in rows if r["dyn_fired"] is not None),
           "voided_n": sum(1 for r in rows if (r["dyn_note"] or "").startswith("voided"))}

    json.dump(rows, open(os.path.join(OUT, "final_table.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    json.dump(rep, open(os.path.join(OUT, "final_report.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print(json.dumps(rep, ensure_ascii=False, indent=1))
    print()
    print("missed positives:")
    for r in pos:
        if r["final"] != "exploitable":
            print("  %-50s %-22s %-14s %s" % (r["id"][:50], r["final_basis"], r["gate_verdict"],
                                              (r["dyn_token"] or "-")[:26]))
    print("false positives:")
    for r in neg:
        if r["final"] == "exploitable":
            print("  %-50s %-22s %-14s %s" % (r["id"][:50], r["final_basis"], r["gate_verdict"],
                                              (r["dyn_token"] or "-")[:26]))


if __name__ == "__main__":
    main()
