
import json, os, re, glob, csv

ROOT = r"D:\4\src"
ENT  = r"D:\4\dataset\entries"
DYN  = os.path.join(ROOT, "dyn")

# a cell is "fault expected" when its own contract names a symptom, not a healthy value.
FAULT_WORDS = ("HEAP_EXHAUSTED","STACK_EXHAUSTED","LOCAL_FILE_DISCLOSED","OUTBOUND_REQUEST",
               "COOKIE_DROPPED","UPSTREAM_COOKIE_DROPPED","QUADRATIC","MARKER_PRESENT=TRUE",
               "WRITE_OK_MARKER","SLOW","LEAK","OVERFLOW","INJECTED","BYPASS")
CLEAN_WORDS = ("NO_FAULT","BLOCKED","REJECTED_BY_LIBRARY","PARSER_DEPTH_LIMIT",
               "MARKER_PRESENT=FALSE","READ_OK","WRITE_OK_NOMARKER","NONE","OK")

def entry_of(eid):
    p = os.path.join(ENT, eid, "entry.json")
    if not os.path.isfile(p):
        return {}
    try:
        return json.load(open(p, encoding="utf-8"))
    except Exception:
        return {}

def build_map(eid, ent):
    m = {}
    fixed_in = str(((ent.get("vulnerability") or {}).get("fixed_in") or "")).strip()
    for c in (ent.get("dynamic_layer") or {}).get("cells") or []:
        cid = c.get("id")
        if not cid:
            continue
        raw = str(c.get("build") or "").strip()
        low = raw.lower()
        if low.startswith("fix"):        kind = "fixed"
        elif low.startswith("vul"):      kind = "vuln"
        elif fixed_in and raw and (raw == fixed_in or raw in fixed_in): kind = "fixed"
        elif fixed_in and raw and (fixed_in in raw): kind = "fixed"
        else: kind = "vuln"   # a bare version that is not the fixed one is the vulnerable line
        m[cid] = {"build": kind, "build_raw": raw,
                  "expect": str(c.get("expect") or "")}
    return m

def classify(expect, observed):
    e = (expect or "").upper().replace(" ", "")
    if any(w in e for w in FAULT_WORDS):
        return "fault"
    if any(w in e for w in CLEAN_WORDS):
        return "clean"
    return "other"

def observed_has(expect, observed):
    """token-level containment: every KEY=VALUE or bare token in expect must appear in observed"""
    e = (expect or "").strip().upper()
    o = (observed or "").strip().upper()
    if not e:
        return True
    if e in o:
        return True
    parts = re.split(r"[,\s]+", e)
    return all(p and p in o for p in parts)

def parse_results(rd, bmap):
    out = []
    rp = os.path.join(rd, "results.txt")
    if not os.path.isfile(rp):
        return out
    for ln in open(rp, encoding="utf-8", errors="replace"):
        s = ln.strip()
        m2 = re.match(r"^(V\d|F\d|E\d)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(PASS|FAIL)$", s)
        if m2:
            cell, rep, ver, fx, exp, obs, cnt, verdict = m2.groups()
            b = bmap.get(cell, {})
            out.append({"cell": cell, "rep": int(rep), "expect": exp, "observed": obs,
                        "got_raw": obs, "fixture": fx, "build_version": ver,
                        "harness_pass": verdict == "PASS",
                        "build": b.get("build", "vuln")})
            continue
        m = re.match(r"^(\S+)\s+rep(\d+)\s+expect=(\S*)\s+(.*?)\s*(PASS|FAIL)$", s)
        if not m or m.group(1).upper() == "TOTAL":
            continue
        cell, rep, exp, body, verdict = m.groups()
        mg = re.search(r"got=\[(.*)\]$", body)
        got = mg.group(1) if mg else body
        b = bmap.get(cell, {})
        out.append({"cell": cell, "rep": int(rep), "expect": exp, "observed": got,
                    "got_raw": got, "harness_pass": verdict == "PASS",
                    "build": b.get("build", "vuln")})
    return out

def parse_matrix(rd, bmap):
    out = []
    mp = os.path.join(rd, "matrix.csv")
    if os.path.isfile(mp):
        for row in csv.DictReader(open(mp, encoding="utf-8-sig")):
            cell = row["cell"]
            b = bmap.get(cell, {})
            out.append({"cell": cell, "rep": int(row.get("rep") or 1),
                        "expect": row.get("expect"), "observed": row.get("observed"),
                        "got_raw": row.get("observed"), "build_version": row.get("version"),
                        "harness_pass": str(row.get("pass")).strip().lower() == "true",
                        "build": b.get("build", "vuln")})
    return out

def summarize(eid, rec):
    ent = entry_of(eid)
    bmap = build_map(eid, ent)
    rd = rec.get("run_dir")
    cells = (parse_results(rd, bmap) + parse_matrix(rd, bmap)) if rd else []
    for c in cells:
        c["contract_match"] = observed_has(c["expect"], c["observed"])
        c["kind"] = classify(c["expect"], c["observed"])
        c["fault_confirmed"] = c["kind"] == "fault" and c["contract_match"]
        c["clean_confirmed"] = c["kind"] == "clean" and c["contract_match"]
    vuln  = [c for c in cells if c["build"] == "vuln"]
    fixed = [c for c in cells if c["build"] == "fixed"]
    vfault   = [c["cell"] for c in vuln  if c["fault_confirmed"]]
    fclean   = [c["cell"] for c in fixed if c["clean_confirmed"]]
    ffault   = [c["cell"] for c in fixed if c["fault_confirmed"]]
    nmatch   = sum(1 for c in cells if c["contract_match"])
    measured = bool(vfault and fclean and not ffault)
    status = "no-run"
    if cells:
        if measured and nmatch == len(cells): status = "triggered-clean"
        elif measured:                       status = "triggered-contract-mismatch"
        else:                                status = "not-triggered"
    return {"entry": eid, "rc": rec.get("rc"), "run_dir": rd, "n_cells": len(cells),
            "n_harness_pass": sum(1 for c in cells if c["harness_pass"]),
            "n_contract_match": nmatch,
            "vuln_fault_cells": sorted(vfault), "fixed_clean_cells": sorted(fclean),
            "fixed_fault_cells": sorted(ffault),
            "unmatched_cells": sorted(c["cell"] for c in cells if not c["contract_match"]),
            "measured_trigger": measured, "status": status, "cells": cells}

def main():
    out = {}
    for f in sorted(glob.glob(os.path.join(DYN, "*.dyn.json"))):
        rec = json.load(open(f, encoding="utf-8"))
        eid = rec["entry"]
        s = summarize(eid, rec)
        out[eid] = s
        print("%-40s %-26s n=%2d ok=%2d V-fault=%s F-clean=%s F-fault=%s" % (
            eid, s["status"], s["n_cells"], s["n_contract_match"],
            ",".join(s["vuln_fault_cells"]) or "-",
            ",".join(s["fixed_clean_cells"]) or "-",
            ",".join(s["fixed_fault_cells"]) or "-"))
    json.dump(out, open(os.path.join(ROOT, "dyn_summary.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    from collections import Counter
    print(Counter(v["status"] for v in out.values()))

main()
