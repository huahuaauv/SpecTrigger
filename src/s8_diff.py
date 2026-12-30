"""S8 - differential control for every dynamic observation.

The dynamic layer can report a fault token for a library version.  That observation
only says the library misbehaved on the input we built; it does not say the adverse
effect is the property the advisory describes, and it does not say the effect belongs
to the affected version.  A reproduction that reports the same token against the
FIXED artifact is measuring something else - a JNI fallback, a scanner quirk, a
program that allocates its own memory - and it must not be allowed to overturn the
static layer.

So we take the program the model already wrote (no new model call), compile and run
it twice: once against the affected artifact, once against the fixed one.  Only a
fault that disappears in the fixed run is treated as a version-specific signal.

This is the "differential control" acceptance check in the design document.  The
earlier pipeline applied it to the ten harness entries (which ship their own
fix/affected cells) and never to the generated cases; here it is applied to all of
them, mechanically.
"""
import json, os, re, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, r"D:\4\src")
import s12_cp

ROOT = r"D:\4\src"
S3B = os.path.join(ROOT, "s3b")
LIBS = os.path.join(S3B, "pylibs")
FIXLIBS = os.path.join(S3B, "fixlibs")
OUTDIR = os.environ.get("S3B_DIR") or os.path.join(ROOT, "s3b_llm")
TASKS = os.path.join(ROOT, "dyn_tasks.json")
OUT = os.environ.get("DIFF_OUT") or os.path.join(ROOT, "diff.json")
PY = r"C:\Users\25114\AppData\Roaming\uv\python\cpython-3.12.14-windows-x86_64-none\python.exe"
M2 = r"C:\Users\25114\.m2\repository"
WORK = os.path.join(ROOT, "_diffgen")
WALL = 150

FAULT = {"MEMORY_AMPLIFIED", "STACK_EXHAUSTED", "HEAP_EXHAUSTED", "SLOW_QUADRATIC",
         "PICKLE_EXECUTED", "ARBITRARY_CLASS_INSTANTIATED", "JNDI_LOOKUP_ATTEMPTED",
         "SOCKET_FACTORY_INSTANTIATED", "ACCEPTED_NON_CRLF_CHUNK_FOOTER",
         "LIMIT_BYPASSED", "INJECTION_ACCEPTED", "RESOURCE_EXHAUSTED"}
CLEAN = {"NO_FAULT", "BLOCKED_BY_LIBRARY", "REJECTED_BY_LIBRARY",
         "LIMIT_ENFORCED", "PATCHED_BEHAVIOUR", "PARSER_REJECTED"}

# Both sides of the control are read by the same rule as the decision layer: a clean token
# only counts when the program that printed it actually reached the library.
SETUP_FAILURE = re.compile(
    r"SETUP_FAILURE=|HARNESS_ERROR=|NoClassDefFoundError|ClassNotFoundException|"
    r"Could not initialize class|ExceptionInInitializerError|UnsatisfiedLinkError|"
    r"NoSuchMethodException|NoSuchFieldException|BUILDER_LOOKUP_FAILED|"
    r"ENC_CLIENT_UNAVAILABLE|InvocationTargetException|[A-Z_]{4,}_UNAVAILABLE=")

VER = re.compile(r"\d+(?:\.\d+)+(?:[.\-][A-Za-z0-9]+)?")


def vkey(v):
    out = []
    for seg in re.split(r"[.\-]", v):
        out.append((0, int(seg), "") if seg.isdigit() else (1, 0, seg))
    return out


def pick_fixed(s, cur):
    """Nearest version in the advisory's fixed field that is above the pinned one."""
    if not s:
        return None, "no fixed version recorded"
    low = s.lower()
    if "none" in low or "no fix" in low or low.strip() == "unknown":
        return None, "the advisory records no fixed release"
    cands = [m.group(0) for m in VER.finditer(s)]
    if not cands:
        return None, "no version number in %r" % s[:60]
    try:
        above = [v for v in cands if vkey(v) > vkey(cur)]
    except TypeError:
        above = []
    if above:
        return sorted(above, key=vkey)[0], ""
    return cands[0], "no fixed release above the pinned version, using %s" % cands[0]


def kv_of(text):
    d = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if m:
            d[m.group(1)] = m.group(2).strip()
    return d


def kind_of(kv, rc, err, out=""):
    res = kv.get("RESULT", "")
    if rc == -9:
        return "timeout", res
    cs = (kv.get("CASE_STATUS") or "").strip().lower()
    if cs.startswith(("surface_unavailable", "surface_not_linkable", "not_linkable")):
        return "no-evidence", res
    if rc != 0 and ("NoClassDefFoundError" in err or "ClassNotFoundException" in err
                    or "cannot find symbol" in err or "error: package" in err
                    or "程序包" in err or "找不到符号" in err):
        return "no-evidence", res
    if not res:
        return "no-result", ""
    if res in FAULT:
        return "fault", res
    if res in CLEAN:
        if res == "NO_FAULT" and SETUP_FAILURE.search(out or ""):
            return "no-evidence", res
        if res == "PARSER_REJECTED":
            return "no-evidence", res
        return "clean", res
    return "bad-token", res


def dist_of(d):
    """(lowercase name, version) from the dist-info sitting in this package dir."""
    if not os.path.isdir(d):
        return None
    for sub in os.listdir(d):
        if sub.endswith(".dist-info"):
            meta = os.path.join(d, sub, "METADATA")
            if not os.path.exists(meta):
                continue
            name = ver = ""
            with open(meta, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Name:") and not name:
                        name = line[5:].strip()
                    elif line.startswith("Version:") and not ver:
                        ver = line[8:].strip()
                    if name and ver:
                        break
            if name:
                return (name.lower(), ver)
    return None


def pip_fixed(name, ver):
    """Fetch the fixed release into its own directory (no deps: the vendored pool
    already supplies them)."""
    dst = os.path.join(FIXLIBS, re.sub(r"[^A-Za-z0-9_.-]", "_", name + "_" + ver))
    if os.path.isdir(dst) and dist_of(dst):
        return dst, ""
    os.makedirs(dst, exist_ok=True)
    cmd = [PY, "-m", "pip", "install", "--no-deps", "--no-cache-dir",
           "--target", dst, "%s==%s" % (name, ver)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
    except subprocess.TimeoutExpired:
        return None, "pip timeout"
    if p.returncode != 0 or not dist_of(dst):
        tail = (p.stderr or p.stdout or "").strip().splitlines()
        return None, "pip: " + (tail[-1][:180] if tail else "unknown")
    return dst, ""


def fixed_pypath(t, name, ver):
    """The same interpreter view, with the package under test moved to the fixed
    release and every other dependency left exactly as the task declared it."""
    want = name.lower()
    old = []
    for p in t.get("pypath") or []:
        full = p if os.path.isabs(p) else os.path.join(LIBS, p)
        old.append(os.path.abspath(full))
    repl = None
    for full in old:
        got = dist_of(full)
        if got and got[0] == want:
            repl = full
            break
    if repl is None:
        cand = os.path.join(LIBS, "%s_%s" % (wanted_dir(name), ver.replace(".", "_")))
        repl = None
    d = None
    for full in old:
        got = dist_of(full)
        if got and got[0] == want and got[1] == ver:
            d = full
            break
    if d is None:
        pool = os.path.join(FIXLIBS, re.sub(r"[^A-Za-z0-9_.-]", "_", name + "_" + ver))
        if os.path.isdir(pool) and dist_of(pool):
            d = pool
        else:
            for p in old:
                got = dist_of(p)
                if got and got[0] == want:
                    sib = os.path.dirname(p)
                    guess = os.path.join(sib, "%s_%s" % (name, ver.replace(".", "_")))
                    if os.path.isdir(guess) and (dist_of(guess) or ())[1:2] == (ver,):
                        d = guess
                        break
        if d is None:
            d, err = pip_fixed(name, ver)
            if not d:
                return None, err
    out = []
    placed = False
    for p in old:
        got = dist_of(p)
        if got and got[0] == want:
            if not placed:
                out.append(d)
                placed = True
            continue
        out.append(p)
    if not placed:
        out.insert(0, d)
    return out, ""


def wanted_dir(name):
    return name


def java_run(files, cp, work, mainc):
    cls = os.path.join(work, "classes")
    os.makedirs(cls, exist_ok=True)
    t0 = time.time()
    try:
        c = subprocess.run(["javac", "-nowarn", "-encoding", "UTF-8", "-cp", cp,
                            "-d", cls] + files, cwd=work, timeout=180, capture_output=True)
    except subprocess.TimeoutExpired:
        return {"rc": -9, "stdout": "", "stderr": "javac TIMEOUT", "elapsed": WALL}
    if c.returncode != 0:
        return {"rc": c.returncode, "stdout": "",
                "stderr": "javac failed: " + c.stderr.decode("utf-8", "replace")[-1200:],
                "elapsed": round(time.time() - t0, 2)}
    try:
        p = subprocess.run(["java", "-Xmx256m", "-cp", cls + ";" + cp, mainc], cwd=work,
                           timeout=WALL, capture_output=True)
        return {"rc": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace"),
                "elapsed": round(time.time() - t0, 2)}
    except subprocess.TimeoutExpired:
        return {"rc": -9, "stdout": "", "stderr": "TIMEOUT", "elapsed": round(time.time() - t0, 2)}


def java_mainc(files):
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
        if re.search(r"public\s+static\s+void\s+main", txt):
            pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", txt, re.M)
            stem = os.path.splitext(os.path.basename(f))[0]
            return (pkg.group(1) + "." + stem) if pkg else stem
    return None


def jarpath(rel):
    return rel if os.path.isabs(rel) else os.path.join(M2, rel)


def py_run(main_f, work, paths):
    env = dict(os.environ)
    env["PYTHONPATH"] = ";".join(p if os.path.isabs(p) else os.path.join(LIBS, p) for p in paths)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    t0 = time.time()
    try:
        p = subprocess.run([PY, main_f], cwd=work, env=env, timeout=WALL, capture_output=True)
        return {"rc": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace"),
                "elapsed": round(time.time() - t0, 2)}
    except subprocess.TimeoutExpired:
        return {"rc": -9, "stdout": "", "stderr": "TIMEOUT", "elapsed": round(time.time() - t0, 2)}


def one(row_no, t, rec, attempt):
    eid = t["eid"]
    base = os.path.join(OUTDIR, eid)
    work_src = os.path.join(base, "attempt" + str(attempt))
    # a salvaged reply is kept next to the attempt directory, so take every sibling
    # whose name starts with attempt<k>; the sources are the same program either way.
    dirs = [work_src]
    if os.path.isdir(base):
        dirs = sorted(os.path.join(base, d) for d in os.listdir(base)
                      if d.startswith("attempt" + str(attempt)) and os.path.isdir(os.path.join(base, d)))
        if work_src in dirs:
            dirs.remove(work_src)
            dirs.insert(0, work_src)
    javas, pys = [], []
    for d in dirs:
        javas += [os.path.join(dp, f) for dp, _, fs in os.walk(d) for f in fs if f.endswith(".java")]
        pys += [os.path.join(dp, f) for dp, _, fs in os.walk(d) for f in fs if f.endswith(".py")]
    if len(pys) > 1:
        pys = [p for p in pys if "attempt" + str(attempt) + os.sep in p] or pys
    lang = t.get("lang") or ("java" if javas else "python")
    cur = str(t.get("version") or "")
    fx, fnote = pick_fixed(t.get("fixed"), cur)
    out = {"eid": eid, "component": t.get("component"), "affected": cur,
           "fixed_version": fx, "fixed_note": fnote, "token": rec.get("token"),
           "mode": t.get("mode")}
    work = os.path.join(WORK, eid)
    if os.path.isdir(work):
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)

    if lang == "java":
        if not javas:
            return dict(out, verdict="undetermined", why="the kept source is not on disk")
        mainc = java_mainc(javas)
        if not mainc:
            return dict(out, verdict="undetermined", why="no main class in the kept source")
        if fx is None:
            return dict(out, verdict="undetermined", why="no fixed artifact: " + fnote)
        cp_cur = ";".join(jarpath(j) for j in (t.get("jars") or []))
        jars, mode, err = s12_cp.resolve(t["component"], fx)
        if not jars:
            return dict(out, verdict="undetermined",
                        why="fixed classpath not resolvable: " + (err or "")[:200])
        run_cur = java_run(javas, cp_cur, os.path.join(work, "cur"), mainc)
        run_fix = java_run(javas, ";".join(jars), os.path.join(work, "fix"), mainc)
        out["cp_mode"] = mode
    else:
        if not pys:
            return dict(out, verdict="undetermined", why="the kept source is not on disk")
        name = (t.get("component") or "").split(":")[-1].strip()
        if not name:
            return dict(out, verdict="undetermined", why="no component name on the task")
        if fx is None:
            return dict(out, verdict="undetermined", why="no fixed artifact: " + fnote)
        pp, err = fixed_pypath(t, name, fx)
        if pp is None:
            return dict(out, verdict="undetermined",
                        why="fixed library not available: " + (err or "")[:200])
        main_f = sorted(pys, key=lambda p: (os.path.dirname(p) != work_src, len(p)))[0]
        run_cur = py_run(main_f, work_src, t.get("pypath") or [])
        run_fix = py_run(main_f, work_src, pp)
        out["fixed_pypath"] = [os.path.basename(p) if os.path.dirname(p) == FIXLIBS else p for p in pp]

    kc, tc = kind_of(kv_of(run_cur["stdout"]), run_cur["rc"], run_cur["stderr"], run_cur["stdout"])
    kf, tf = kind_of(kv_of(run_fix["stdout"]), run_fix["rc"], run_fix["stderr"], run_fix["stdout"])
    out.update({"repro_kind": kc, "repro_token": tc, "fixed_kind": kf, "fixed_token": tf,
                "repro_rc": run_cur["rc"], "fixed_rc": run_fix["rc"],
                "repro_elapsed": run_cur["elapsed"], "fixed_elapsed": run_fix["elapsed"],
                "libversion_affected": kv_of(run_cur["stdout"]).get("LIBVERSION", ""),
                "libversion_fixed": kv_of(run_fix["stdout"]).get("LIBVERSION", ""),
                "fixed_tail": (run_fix["stdout"] or "")[-400:],
                "fixed_err": (run_fix["stderr"] or "")[-400:]})
    if kc != "fault":
        out["verdict"] = "flaky"
        out["why"] = "the same program no longer faults on the affected artifact (%s)" % kc
    elif kf == "clean":
        out["verdict"] = "confirmed"
        out["why"] = "%s on %s, %s on %s" % (tc, cur, tf, fx)
    elif kf == "fault":
        out["verdict"] = "refuted"
        out["why"] = "the same token appears on the fixed artifact (%s on %s), so the effect is not version specific" % (tf, fx)
    else:
        out["verdict"] = "undetermined"
        out["why"] = "the fixed run is inconclusive (%s)" % kf
    print("%-2d %-50s %-14s aff=%-30s fix=%-30s %s"
          % (row_no, eid[:50], out["verdict"], (tc or "-")[:30], (tf or "-")[:30],
             out["why"][:60]), flush=True)
    return out


def main():
    only = [x for x in (os.environ.get("ONLY") or "").split(",") if x.strip()]
    tasks = json.load(open(TASKS, encoding="utf-8"))
    todo = []
    for t in tasks:
        eid = t["eid"]
        p = os.path.join(OUTDIR, eid + ".s3b.json")
        if not os.path.exists(p):
            continue
        rec = json.load(open(p, encoding="utf-8"))
        if rec.get("verdict") != "triggered":
            continue
        att = None
        tok = rec.get("token")
        for a in rec.get("attempts") or []:
            if a.get("grade") == "fault":
                att, tok = a.get("attempt"), a.get("token") or tok
                break
        if att is None:
            continue
        if only and eid not in only:
            continue
        todo.append((eid, t, dict(rec, token=tok), att))
    todo.sort(key=lambda r: r[0])
    print("fault attempts to control:", len(todo), flush=True)
    os.makedirs(FIXLIBS, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    got = {}

    def job(args):
        i, (eid, t, rec, att) = args
        try:
            return eid, one(i, t, rec, att)
        except Exception as e:  # noqa: BLE001
            return eid, {"eid": eid, "verdict": "undetermined", "why": "stage error: %r" % (e,)}

    with ThreadPoolExecutor(max_workers=int(os.environ.get("THREADS", "4"))) as ex:
        for eid, row in ex.map(job, list(enumerate(todo, 1))):
            got[eid] = row
            json.dump(got, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    from collections import Counter
    print(Counter(v["verdict"] for v in got.values()), flush=True)


if __name__ == "__main__":
    main()
