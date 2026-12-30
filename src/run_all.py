"""run_all.py - drive the src pipeline end to end.

Stages, in order, each one reading only the JSON written by the stage before it:

  S0  corpus   (frozen, inherited from the reference run; reused as-is)
  S1  cards    (frozen, inherited from the reference run; reused as-is)
  S2a s2_scan.py        walk every snapshot once, run every probe, write obs/
  S2b s2_resolve.py     resolve the pinned version of the component from build files
  S2c s2_judge.py       three-valued verdict per entry -> verdicts/
  S3  s3_gate.py        exit gate: an unbacked exclusion is undecided, not excluded -> gate.json
  S4  s4_tasks.py       pick the entries that need a dynamic run -> dyn_tasks.json
  S5  s5_dyn.py         run the project's own harness where one exists -> dyn/
  S6  s6_parse.py       parse the harness cells -> dyn_summary.json
  S7  s7_s3b.py         let the model write a reproduction, run it -> s3b_llm/
  S8  s8_diff.py        run the same reproduction against the fixed artifact -> diff.json
  S10 s10_report.py     fuse the layers -> report/final_table.json, report/final_report.json
  S11 s11_report_md.py  render the report -> report/实验报告.md

Usage:
  python run_all.py                 run everything that can be run
  python run_all.py --from s7       resume at a stage
  python run_all.py --only s10,s11  run just these
  python run_all.py --list          show the stage table

Environment knobs are passed straight through (RESCAN, ONLY, THREADS, ATTEMPTS, CHAT_BUDGET).
"""
import os, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(ROOT, "logs")

STAGES = [
    ("s2a", "s2_scan.py", "scan every snapshot with every probe"),
    ("s2b", "s2_resolve.py", "resolve pinned versions"),
    ("s2c", "s2_judge.py", "three-valued verdict per entry"),
    ("s3", "s3_gate.py", "exit gate"),
    ("s4", "s4_tasks.py", "select entries for a dynamic run"),
    ("s5", "s5_dyn.py", "run the shipped harnesses"),
    ("s6", "s6_parse.py", "parse harness cells"),
    ("s7", "s7_s3b.py", "generated reproductions"),
    ("s8", "s8_diff.py", "differential control against the fixed artifact"),
    ("s10", "s10_report.py", "fuse the layers"),
    ("s12", "s12_ablate.py", "ablation of the fusion rules"),
    ("s13", "s13_repro.py", "repeatability of the dynamic layer"),
    ("s11", "s11_report_md.py", "render the report"),
]


def main(argv):
    if "--list" in argv:
        for k, f, d in STAGES:
            print("%-5s %-18s %s" % (k, f, d))
        return 0
    only = None
    start = None
    for i, a in enumerate(argv):
        if a == "--only" and i + 1 < len(argv):
            only = [x.strip() for x in argv[i + 1].split(",") if x.strip()]
        if a == "--from" and i + 1 < len(argv):
            start = argv[i + 1].strip()
    os.makedirs(LOGS, exist_ok=True)
    todo = []
    hit = start is None
    for k, f, d in STAGES:
        if start and k == start:
            hit = True
        if not hit:
            continue
        if only and k not in only:
            continue
        todo.append((k, f, d))
    rc_all = 0
    for k, f, d in todo:
        path = os.path.join(ROOT, f)
        if not os.path.exists(path):
            print("[skip] %-5s %s (not present)" % (k, f))
            continue
        t0 = time.time()
        log = os.path.join(LOGS, f.replace(".py", ".log"))
        print("[run ] %-5s %s ..." % (k, f), flush=True)
        with open(log, "w", encoding="utf-8", errors="replace") as fh:
            r = subprocess.run([sys.executable, path], cwd=ROOT, stdout=fh,
                               stderr=subprocess.STDOUT)
        dt = time.time() - t0
        print("[done] %-5s %s rc=%d %.1fs -> %s" % (k, f, r.returncode, dt, os.path.basename(log)), flush=True)
        if r.returncode != 0:
            rc_all = r.returncode
            print("[stop] stage failed, see %s" % log)
            break
    return rc_all


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
