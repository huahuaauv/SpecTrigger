
import json, os, sys, subprocess, time, re, glob

ROOT = r"D:\4\src"
ENT  = r"D:\4\dataset\entries"
OUT  = os.path.join(ROOT, "dyn")
os.makedirs(OUT, exist_ok=True)

HARNESS = sorted(d for d in os.listdir(ENT)
                 if os.path.isfile(os.path.join(ENT, d, "run.ps1")))

def run_one(eid, reps=1, timeout=900):
    d = os.path.join(ENT, eid)
    t0 = time.time()
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-File", os.path.join(d, "run.ps1"), "-Reps", str(reps)]
    try:
        p = subprocess.run(cmd, cwd=d, capture_output=True, text=True,
                           timeout=timeout, encoding="utf-8", errors="replace")
        rc, out, err = p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as e:
        rc, out, err = -9, (e.stdout or ""), "TIMEOUT"
    dt = time.time() - t0
    # newest run dir
    runs = sorted(glob.glob(os.path.join(d, "runs", "*")))
    rd = runs[-1] if runs else None
    res = {"entry": eid, "rc": rc, "elapsed_s": round(dt, 1), "run_dir": rd,
           "cells": [], "total": None}
    if rd:
        rp = os.path.join(rd, "results.txt")
        if os.path.isfile(rp):
            txt = open(rp, encoding="utf-8", errors="replace").read()
            for ln in txt.splitlines():
                m = re.match(r"^(\S+)\s+rep(\d+)\s+expect=(\S+)\s+control_text=(\S+)\s+got=\[(.*)\]\s+(PASS|FAIL)\s*$", ln)
                if m:
                    cell, rep, exp, ctl, body, verdict = m.groups()
                    obs = ""
                    mo = re.search(r"OBSERVABLE=(\S+)", body)
                    if mo: obs = mo.group(1)
                    tf = ""
                    mt = re.search(r"TOP_FRAME=(\S+)", body)
                    if mt: tf = mt.group(1)
                    res["cells"].append({"cell": cell, "rep": int(rep), "expect": exp,
                                         "control_text": ctl, "observable": obs,
                                         "top_frame": tf, "verdict": verdict})
            mt = re.search(r"TOTAL (\d+)/(\d+) PASS", txt)
            if mt: res["total"] = [int(mt.group(1)), int(mt.group(2))]
    res["stdout_tail"] = out[-1500:]
    res["stderr_tail"] = err[-800:]
    return res

def main():
    only = os.environ.get("ONLY")
    ids = [x for x in only.split(",")] if only else HARNESS
    for eid in ids:
        r = run_one(eid)
        json.dump(r, open(os.path.join(OUT, eid + ".dyn.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(eid, "rc=%s" % r["rc"], "total=%s" % r["total"], "%.0fs" % r["elapsed_s"],
              "cells=%d" % len(r["cells"]), flush=True)

if __name__ == "__main__":
    main()
