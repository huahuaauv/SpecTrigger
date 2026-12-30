"""S3b - test-case construction delegated to the model.

This stage only provisions the environment, runs the program the model wrote,
and grades the outcome against a fixed token contract.  No probe in this
directory is authored by the pipeline itself.
"""
import json, os, re, shutil, subprocess, sys, time, threading

sys.path.insert(0, r"D:\4\api")
from client import chat

ROOT = r"D:\4\src"
S3B = os.path.join(ROOT, "s3b")
LIBS = os.path.join(S3B, "pylibs")
JAVAROOT = os.path.join(S3B, "java")
OUTDIR = os.path.join(ROOT, "s3b_llm")
PY = r"C:\Users\25114\AppData\Roaming\uv\python\cpython-3.12.14-windows-x86_64-none\python.exe"
M2 = r"C:\Users\25114\.m2\repository"

def jarpath(rel):
    """A classpath entry may be a path relative to the local repository or absolute."""
    if os.path.isabs(rel):
        return rel
    return os.path.join(M2, rel)


def cp_of(t):
    return ";".join(jarpath(j) for j in (t.get("jars") or []))

MAX_ATTEMPTS = 3

CHAT_BUDGET = int(os.environ.get("CHAT_BUDGET", "600"))
CHAT_RETRIES = int(os.environ.get("CHAT_RETRIES", "3"))


def chat_bounded(msgs, **kw):
    """chat() with a hard wall-clock guard.

    urllib's own timeout only bounds a single socket read, so a server that
    accepts the connection and then stalls leaves the thread blocked forever.
    Run the call in a daemon thread and give up after CHAT_BUDGET seconds.
    """
    box = {}

    def run():
        try:
            box["ok"] = chat(msgs, **kw)
        except Exception as e:  # noqa: BLE001
            box["err"] = e

    th = threading.Thread(target=run, daemon=True)
    t0 = time.time()
    th.start()
    th.join(CHAT_BUDGET)
    if th.is_alive():
        raise TimeoutError("chat exceeded %ss wall clock" % CHAT_BUDGET)
    if "err" in box:
        raise box["err"]
    return box["ok"]

WALL = 150

FAULT_TOKENS = [
    "MEMORY_AMPLIFIED", "STACK_EXHAUSTED", "HEAP_EXHAUSTED", "SLOW_QUADRATIC",
    "PICKLE_EXECUTED", "ARBITRARY_CLASS_INSTANTIATED", "JNDI_LOOKUP_ATTEMPTED",
    "SOCKET_FACTORY_INSTANTIATED", "ACCEPTED_NON_CRLF_CHUNK_FOOTER",
    "LIMIT_BYPASSED", "INJECTION_ACCEPTED", "RESOURCE_EXHAUSTED",
]
CLEAN_TOKENS = [
    "NO_FAULT", "BLOCKED_BY_LIBRARY", "REJECTED_BY_LIBRARY",
    "LIMIT_ENFORCED", "PATCHED_BEHAVIOUR", "PARSER_REJECTED",
]
CLEAN = set(CLEAN_TOKENS)
FAULT = set(FAULT_TOKENS)

# A program that ends by printing a clean token can still have failed before it ever
# touched the library: a missing transitive dependency, a reflective lookup that found
# no such method, a harness that could not start.  Those runs report NO_FAULT because
# the case never executed, not because the case was handled safely, so they are read as
# "no evidence" rather than "clean".  Only checked for NO_FAULT: in BLOCKED_BY_LIBRARY
# and REJECTED_BY_LIBRARY the class-loading failure IS the finding.
SETUP_FAILURE = re.compile(
    r"SETUP_FAILURE=|HARNESS_ERROR=|NoClassDefFoundError|ClassNotFoundException|"
    r"Could not initialize class|ExceptionInInitializerError|UnsatisfiedLinkError|"
    r"NoSuchMethodException|NoSuchFieldException|BUILDER_LOOKUP_FAILED|"
    r"ENC_CLIENT_UNAVAILABLE|InvocationTargetException|[A-Z_]{4,}_UNAVAILABLE=")

SQ = chr(39)

SYSTEM = "\n".join([
    "You are the case-construction step of a vulnerability detection pipeline.",
    "Your only job is to write a runnable program that exercises one specific version",
    "of one library the way the downstream project does, and reports honestly what",
    "the library does with attacker controlled input.",
    "",
    "You get the advisory facts and a ready-made runtime environment. You do NOT",
    "get the downstream project; this is a library-level reproduction, so nobody",
    "can tell you which API the project calls - you must find the surface in the",
    "advisory wording and in the library itself.",
    "",
    "Reply with exactly one JSON object and nothing else. No prose, no fences.",
    "",
    "Schema:",
    '  {"surface": str, "files": [{"path": str, "content": str}],',
    '   "run": {"kind": "python"} or {"kind": "java", "main_class": str},',
    '   "expect": {"fault_token": str, "why": str}, "rationale": str}',
    "",
    "Hard requirements:",
    "1. files[].path is relative, ends in .py or .java, at most 4 files, each",
    "   content under 40000 characters. Do not use '..' in a path.",
    "2. The program writes KEY=VALUE lines to stdout. Its last line must be",
    "   exactly RESULT=<TOKEN>.",
    "3. TOKEN is computed at run time from what actually happened. Never print",
    "   RESULT unconditionally, never hard-code the failing branch, never return",
    "   a token you did not observe.",
    "4. Allowed tokens:",
    "   fault: " + ", ".join(FAULT_TOKENS),
    "   clean: " + ", ".join(CLEAN_TOKENS),
    "   Use a fault token only when you actually saw the adverse effect; use a",
    "   clean token when the library handled the input safely.",
    "5. Also print LIBVERSION=<the version string the library reports at run",
    "   time>, obtained from the imported library, not typed by hand into a",
    "   constant you never verify.",
    "6. Budget: 150 s wall clock, 512 MB of address space, loopback only.",
    "7. Prefer one file under 150 lines. If it cannot run, say so through the",
    "   output rather than crashing before RESULT.",
    "8. The reproduction must exercise the library entry point the advisory",
    "   describes (parse / decode / read / load / connect / encode ...). A",
    "   program that sleeps to fake slowness or allocates to fake memory is not",
    "   a reproduction and will be rejected.",
])

TASKS_FILE = os.environ.get("TASKS_FILE", "").strip() or os.path.join(ROOT, "dyn_tasks.json")


def load_tasks():
    """S3b tasks are produced by S11 from the frozen corpus, the S1 card, the S2
    observation and the local runtime pool.  Nothing here names a case."""
    if not os.path.exists(TASKS_FILE):
        raise SystemExit("no task descriptors at " + TASKS_FILE)
    with open(TASKS_FILE, encoding="utf-8") as fh:
        tasks = json.load(fh)
    for t in tasks:
        t.setdefault("usages", [])
        t.setdefault("mode", "replay" if t["usages"] else "discover")
        if ":" not in str(t.get("component", "")):
            t.setdefault("lang", "python")
    return tasks


MAX_ATTEMPTS = int(os.environ.get("ATTEMPTS", "2"))


def task_json_path(eid):
    return os.path.join(OUTDIR, eid + ".s3b.json")


def redact(text):
    return text


def env_block(t):
    if t["lang"] == "python":
        dirs = ";".join(os.path.join(LIBS, p) for p in t["pypath"])
        return "\n".join([
            "Runtime: python 3.12, interpreter " + PY,
            "PYTHONPATH for this task: " + dirs,
            "The library is already installed in that path; import it normally.",
            "pandas and numpy are present. psutil is NOT installed.",
            "Use time.perf_counter for timing and tracemalloc for python-level memory.",
            "Write your file so that it is run as: python <your file>",
        ])
    jars = cp_of(t)
    return "\n".join([
        "Runtime: java 17 (javac 17.0.18).",
        "Classpath to compile and run against: " + jars,
        "Everything you put in classes/ is compiled first:",
        "  javac -nowarn -encoding UTF-8 -cp <above> -d classes *.java",
        "  java -Xmx256m -cp classes;<above> <main_class>",
        "Only the jars listed above are on the classpath; nothing else is.",
    ])


def build_user(t, prev):
    parts = [
        "ADVISORY FACTS",
        "cve_or_id: " + t["cve"],
        "component: " + t["component"],
        "version under test: " + t["version"],
        "version where the behaviour changed: " + t["fixed"],
        "surface described by the advisory: " + t["surface"],
        "",
        "advisory text:",
        t["advisory"],
        "",
        "ENVIRONMENT",
        env_block(t),
        "",
        "OUTPUT CONTRACT",
        "Print <one line per fact>. Finish with exactly one RESULT=<TOKEN> line.",
        "Allowed tokens: " + ", ".join(FAULT_TOKENS + CLEAN_TOKENS),
        "LIBVERSION must report what the library itself says at run time.",
        "",
    ]
    us = t.get("usages") or []
    if us:
        parts += [
            "",
            "DOWNSTREAM USAGE (real call sites the pipeline extracted from the project)",
        ] + ["  " + u for u in us] + [
            "",
            "The downstream project reaches " + t["component"] + " " + t["version"] + " only",
            "through call sites like the ones above. Your program must replay one of them:",
            "same library entry point, same shape of arguments, then feed it input that an",
            "attacker controls. If the project's argument shape makes the advisory effect",
            "impossible, the program must say so with the token that describes what the",
            "library did instead.",
        ]
    parts += [
        "",
        "TASK",
        "Write the smallest program that drives " + t["component"] + " " + t["version"],
        "through the surface above and reports what happened. Then return the JSON.",
        "",
        "Both outcomes are valid. A RESULT that names an adverse effect and a RESULT",
        "that names clean handling are equally useful: the token must describe what the",
        "library actually did. Never print a fault token for something you did not",
        "observe, and never print a clean token to hide a failure to build the case.",
    ]
    if prev is not None:
        parts += [
            "",
            "PREVIOUS ATTEMPT FAILED",
            "Your previous plan:",
            str(prev.get("plan_json") or ""),
            "",
            "Its source files were:",
            str(prev.get("files_text") or ""),
            "",
            "It was run and produced:",
            "returncode=" + str(prev["rc"]) + " elapsed=" + str(prev["elapsed"]) + "s",
            "stdout:",
            str(prev.get("stdout") or "")[-2500:],
            "stderr:",
            str(prev.get("stderr") or "")[-2500:],
            "verdict: " + str(prev.get("grade")),
            "",
            "Fix the program. Keep the same JSON schema. If the attempt proved the",
            "environment cannot express this surface, still return JSON but say so",
            "in rationale and report a clean token you actually observed.",
        ]
    return "\n".join(parts)


def parse_plan(text):
    if not text:
        return None, "empty response"
    s = text.strip()
    s = re.sub(r"^[a-zA-Z ]*" + SQ + SQ + SQ + r"[a-zA-Z]*", "", s)
    s = s.replace(chr(96) * 3 + "json", "").replace(chr(96) * 3, "")
    i, j = s.find("{"), s.rfind("}")
    if i < 0 or j <= i:
        return None, "no json object"
    blob = s[i:j + 1]
    try:
        return json.loads(blob), None
    except Exception as e:
        return None, "json error: " + str(e)[:200]


# Salvage: a prose answer that contains exactly one fenced code block is still a runnable case.
# Used only when parse_plan() found no JSON at all, so a well formed answer always wins.
import re

BT = chr(96) * 3


def class_name(body):
    i = body.find(" class ")
    if i < 0:
        i = body.find("class ")
    if i < 0:
        return ""
    j = body.index("class ", i) + 6
    k = j
    while k < len(body) and (body[k].isalnum() or body[k] == "_"):
        k += 1
    return body[j:k] if k > j else ""


def salvage(text):
    parts = (text or "").split(BT)
    if len(parts) < 3:
        return None
    bodies = []
    for i in range(1, len(parts) - 1, 2):
        seg = parts[i]
        nl = seg.find(chr(10))
        lang = seg[:nl].strip().lower() if nl > 0 else ""
        body = seg[nl + 1:] if nl > 0 else seg
        if body.strip() and not body.strip().startswith("{"):
            bodies.append((lang, body))
    if len(bodies) != 1:
        return None
    lang, body = bodies[0]
    if lang in ("python", "py"):
        kind, path, main_class = "python", "main.py", ""
    else:
        main_class = class_name(body)
        if not main_class:
            return None
        kind, path = "java", main_class + ".java"
    run = {"kind": kind}
    if main_class:
        run["main_class"] = main_class
    return {"surface": "(salvaged from a prose reply)",
            "files": [{"path": path, "content": body}],
            "run": run,
            "expect": {"fault_token": "", "why": "salvaged"},
            "rationale": (text or "")[:400]}


def materialize(work, plan):
    files = plan.get("files")
    if not isinstance(files, list) or not files:
        return ["files[] missing"]
    if len(files) > 4:
        return ["too many files"]
    errs = []
    written = []
    for f in files:
        if not isinstance(f, dict):
            errs.append("file entry not an object")
            continue
        rel = str(f.get("path", "")).replace("\\", "/").strip()
        content = f.get("content")
        if not rel or not isinstance(content, str):
            errs.append("file without path/content")
            continue
        if ".." in rel or rel.startswith("/"):
            errs.append("illegal path " + rel)
            continue
        if not (rel.endswith(".py") or rel.endswith(".java")):
            errs.append("illegal extension " + rel)
            continue
        if len(content) > 40000:
            errs.append("file too large " + rel)
            continue
        dst = os.path.join(work, rel)
        os.makedirs(os.path.dirname(dst) or work, exist_ok=True)
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(content)
        written.append(dst)
    if not written and not errs:
        errs.append("nothing written")
    return errs


def run_program(t, work, plan):
    run = plan.get("run") or {}
    kind = run.get("kind") or ("java" if t["lang"] == "java" else "python")
    t0 = time.time()
    if kind == "python":
        pys = [os.path.join(dp, f) for dp, _, fs in os.walk(work) for f in fs if f.endswith(".py")]
        if not pys:
            return {"rc": -1, "stdout": "", "stderr": "no .py file written", "elapsed": 0.0}
        main = run.get("main") or sorted(pys, key=lambda p: (os.path.dirname(p) != work, len(p)))[0]
        if not os.path.exists(main):
            main = pys[0]
        env = dict(os.environ)
        env["PYTHONPATH"] = ";".join(os.path.join(LIBS, p) for p in t["pypath"])
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        try:
            p = subprocess.run([PY, main], cwd=work, env=env, timeout=WALL,
                               capture_output=True)
            return {"rc": p.returncode,
                    "stdout": p.stdout.decode("utf-8", "replace"),
                    "stderr": p.stderr.decode("utf-8", "replace"),
                    "elapsed": round(time.time() - t0, 2)}
        except subprocess.TimeoutExpired:
            return {"rc": -9, "stdout": "", "stderr": "TIMEOUT after " + str(WALL) + "s",
                    "elapsed": round(time.time() - t0, 2)}
    javas = [os.path.join(dp, f) for dp, _, fs in os.walk(work) for f in fs if f.endswith(".java")]
    if not javas:
        return {"rc": -1, "stdout": "", "stderr": "no .java file written", "elapsed": 0.0}
    cp = cp_of(t)
    cls = os.path.join(work, "classes")
    os.makedirs(cls, exist_ok=True)
    try:
        c = subprocess.run(["javac", "-nowarn", "-encoding", "UTF-8", "-cp", cp,
                            "-d", cls] + javas, cwd=work, timeout=180, capture_output=True)
    except subprocess.TimeoutExpired:
        return {"rc": -9, "stdout": "", "stderr": "javac TIMEOUT", "elapsed": round(time.time() - t0, 2)}
    if c.returncode != 0:
        return {"rc": c.returncode, "stdout": c.stdout.decode("utf-8", "replace"),
                "stderr": "javac failed: " + c.stderr.decode("utf-8", "replace")[-2500:],
                "elapsed": round(time.time() - t0, 2)}
    mainc = (run.get("main_class") or "").strip()
    if not mainc:
        for f in javas:
            with open(f, encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
            m = re.search(r"public\s+static\s+void\s+main", txt)
            if m:
                pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", txt, re.M)
                stem = os.path.splitext(os.path.basename(f))[0]
                mainc = (pkg.group(1) + "." + stem) if pkg else stem
                break
    if not mainc:
        return {"rc": -1, "stdout": "", "stderr": "cannot determine main class", "elapsed": round(time.time() - t0, 2)}
    full = cls + ";" + cp
    try:
        p = subprocess.run(["java", "-Xmx256m", "-cp", full, mainc], cwd=work,
                           timeout=WALL, capture_output=True)
        return {"rc": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace"),
                "stderr": p.stderr.decode("utf-8", "replace"),
                "elapsed": round(time.time() - t0, 2)}
    except subprocess.TimeoutExpired:
        return {"rc": -9, "stdout": "", "stderr": "TIMEOUT after " + str(WALL) + "s",
                "elapsed": round(time.time() - t0, 2)}


def kv_of(text):
    d = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if m:
            d[m.group(1)] = m.group(2).strip()
    return d


def grade(t, run, plan):
    kv = kv_of(run["stdout"])
    res = kv.get("RESULT", "")
    libv = kv.get("LIBVERSION", "")
    note = []
    if run["rc"] == -9:
        return "timeout", res, "the program exceeded the wall clock budget"
    # A run that could not link the library is not evidence about the library.  The
    # program says so itself (CASE_STATUS) or the class loader says so; in both cases
    # the honest reading is "not established", never "safe".
    cs = (kv.get("CASE_STATUS") or "").strip().lower()
    if cs.startswith("surface_unavailable") or cs.startswith("surface_not_linkable")             or cs.startswith("not_linkable"):
        return "no-evidence", "", "the case itself reports the surface is not present in the given artifact"
    err = run.get("stderr") or ""
    if run["rc"] != 0 and ("NoClassDefFoundError" in err or "ClassNotFoundException" in err
                           or "cannot find symbol" in err or "error: package" in err):
        return "no-evidence", "", "the given classpath could not load the library: " + (err.strip().splitlines() or [""])[0][:180]
    if not res:
        return "no-result", "", "no RESULT line on stdout"
    if res in FAULT:
        if libv and t["version"].split()[-1] not in libv and t["version"] not in libv:
            note.append("LIBVERSION=" + libv + " does not match " + t["version"])
        return "fault", res, "; ".join(note) or "the program reported an adverse effect"
    if res in CLEAN:
        if res == "NO_FAULT":
            m = SETUP_FAILURE.search(run["stdout"] or "")
            if m:
                return "no-evidence", res, ("the case never reached the library (%s), so the "
                                            "clean token only says the case did not run" % m.group(0))
        if res == "PARSER_REJECTED":
            return "no-evidence", res, ("the program rejected its own input instead of exercising "
                                        "the library, so the token is not evidence either way")
        return "clean", res, "the program reported safe handling"
    return "bad-token", res, "token not in the allowed vocabulary"


def one_attempt(t, attempt, prev):
    work = os.path.join(OUTDIR, t["eid"], "attempt" + str(attempt))
    if os.path.isdir(work):
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": build_user(t, prev)}]
    rec = {"eid": t["eid"], "attempt": attempt, "usage": None}
    t0 = time.time()
    try:
        r = None
        last = None
        for _try in range(CHAT_RETRIES):
            try:
                r = chat_bounded(msgs, reasoning_effort="high", max_tokens=60000, temperature=0.2, timeout=1800)
                break
            except Exception as e:
                # A stalled connection looks exactly like a slow reply until the wall clock
                # expires. Reopening it is cheap next to losing the attempt, so retry - the
                # reply we want carries the case, the stop carries nothing.
                last = e
                time.sleep(3)
        if r is None:
            raise last

        ch = r["choices"][0]
        text = ch["message"].get("content") or ""
        rec["usage"] = r.get("usage")
        rec["finish_reason"] = ch.get("finish_reason")
        if not text.strip():
            rec["error"] = "empty content (finish_reason=%s, usage=%s)" % (
                ch.get("finish_reason"), json.dumps(r.get("usage")))
            rec["elapsed"] = round(time.time() - t0, 1)
            return rec
    except Exception as e:
        rec["error"] = "api: " + str(e)[:400]
        rec["elapsed"] = round(time.time() - t0, 1)
        return rec
    rec["elapsed"] = round(time.time() - t0, 1)
    with open(os.path.join(work, "response.txt"), "w", encoding="utf-8") as fh:
        fh.write(text or "")
    plan, err = parse_plan(text)
    if plan is None:
        plan = salvage(text)
        if plan is not None:
            err = (str(err) or "") + " | salvaged"
        plan = salvage(text)
        err = (str(err) or '') + (' | salvaged' if plan else '')
    if plan is None:
        rec["error"] = "plan: " + str(err)
        rec["grade"] = "no-plan"
        rec["rc"] = -1
        return rec
    errs = materialize(work, plan)
    if errs:
        rec["error"] = "materialize: " + "; ".join(errs)
        rec["grade"] = "no-plan"
        rec["rc"] = -1
        rec["plan"] = plan
        return rec
    run = run_program(t, work, plan)
    g, tok, why = grade(t, run, plan)
    rec.update({"plan": plan, "rc": run["rc"], "elapsed_run": run["elapsed"],
                "stdout": run["stdout"][-4000:], "stderr": run["stderr"][-4000:],
                "grade": g, "token": tok, "why": why})
    with open(os.path.join(work, "run.log"), "w", encoding="utf-8") as fh:
        fh.write("rc=" + str(run["rc"]) + "\n" + run["stdout"] + "\n--- stderr ---\n" + run["stderr"])
    return rec


def files_text(work):
    out = []
    for dp, _, fs in os.walk(work):
        for f in fs:
            if f.endswith(".py") or f.endswith(".java"):
                p = os.path.join(dp, f)
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        out.append("--- " + f + " ---\n" + fh.read())
                except Exception:
                    pass
    return "\n".join(out)[:12000]


def prev_from(rec, work):
    return {
        "plan_json": json.dumps(rec.get("plan"), ensure_ascii=False)[:4000] if rec.get("plan") else (rec.get("error") or ""),
        "files_text": files_text(work),
        "rc": rec.get("rc"),
        "elapsed": rec.get("elapsed_run", rec.get("elapsed")),
        "stdout": rec.get("stdout", "") or "",
        "stderr": (rec.get("stderr", "") or "") + "\n" + (rec.get("error") or ""),
        "grade": rec.get("grade"),
        "token": rec.get("token"),
    }


def solve(t):
    best = None
    prev = None
    attempts = []
    start = 1
    if os.environ.get("RESUME", "").strip():
        old = None
        try:
            with open(task_json_path(t["eid"]), encoding="utf-8") as fh:
                old = json.load(fh)
        except Exception:
            old = None
        if old and old.get("attempts"):
            attempts = list(old["attempts"])
            start = len(attempts) + 1
            last = attempts[-1]
            prev = prev_from(last, os.path.join(OUTDIR, t["eid"], "attempt" + str(last.get("attempt"))))
            for r in attempts:
                if r.get("grade") == "fault":
                    best = r
                    break
    if os.environ.get("STOP_ON_CLEAN", "").strip() == "1" and any(
            a.get("grade") == "clean" for a in attempts):
        best = None
        start = MAX_ATTEMPTS + 1          # a clean observation stands; do not ask again
    if best is None:
        for k in range(start, MAX_ATTEMPTS + 1):
            rec = one_attempt(t, k, prev)
            attempts.append(rec)
            if rec.get("grade") == "fault":
                best = rec
                break
            if rec.get("grade") == "clean" and os.environ.get("STOP_ON_CLEAN", "").strip() == "1":
                break
            work = os.path.join(OUTDIR, t["eid"], "attempt" + str(k))
            prev = prev_from(rec, work)
    out = {"eid": t["eid"], "component": t["component"], "version": t["version"],
           "fixed": t["fixed"], "verdict": None, "attempts": attempts}
    if best:
        out["verdict"] = "triggered"
        out["token"] = best["token"]
        out["attempt_used"] = best["attempt"]
    elif attempts:
        clean = [a for a in attempts if a.get("grade") == "clean"]
        pick = clean[-1] if clean else attempts[-1]
        out["verdict"] = "not-triggered" if clean else "no-case"
        out["token"] = pick.get("token")
        out["attempt_used"] = pick.get("attempt")
        out["n_attempts"] = len(attempts)
    else:
        out["verdict"] = "no-case"
    if attempts and attempts[-1].get("error"):
        out["last_error"] = attempts[-1]["error"]
    return out


def main():
    only = os.environ.get("ONLY", "").strip()
    nthr = int(os.environ.get("THREADS", "3"))
    tasks = [t for t in load_tasks() if (not only or t["eid"] in only.split(","))]
    os.makedirs(OUTDIR, exist_ok=True)
    results = {}
    lock = threading.Lock()
    # skip entries whose earlier run already reached a terminal verdict (RESUME=1 only)
    if os.environ.get("RESUME", "").strip() and not only:
        keep = []
        for t in tasks:
            try:
                with open(task_json_path(t["eid"]), encoding="utf-8") as fh:
                    old = json.load(fh)
            except Exception:
                old = None
            if old and old.get("verdict") in ("triggered", "not-triggered") and old.get("attempts"):
                results[t["eid"]] = old
                continue
            keep.append(t)
        tasks = keep
        print("resume: keeping", len(results), "finished, running", len(tasks), flush=True)

    def work(t):
        t0 = time.time()
        try:
            r = solve(t)
        except Exception as e:
            r = {"eid": t["eid"], "verdict": "error", "error": str(e)[:500], "attempts": []}
        r["wall_s"] = round(time.time() - t0, 1)
        with lock:
            results[t["eid"]] = r
            with open(task_json_path(t["eid"]), "w", encoding="utf-8") as fh:
                json.dump(r, fh, ensure_ascii=False, indent=1)
            print("%-52s %-15s %s (%ss)" % (t["eid"][:52], r["verdict"],
                                            r.get("token", ""), r["wall_s"]), flush=True)

    ths = []
    for t in tasks:
        while len([x for x in ths if x.is_alive()]) >= nthr:
            time.sleep(1)
        th = threading.Thread(target=work, args=(t,))
        th.start()
        ths.append(th)
    for th in ths:
        th.join()
    sp = os.path.join(OUTDIR, "s3b_summary.json")
    prev = {}
    if os.path.exists(sp):
        try:
            with open(sp, encoding="utf-8") as fh0:
                prev = json.load(fh0) or {}
        except Exception:
            prev = {}
    prev.update(results)
    with open(sp, "w", encoding="utf-8") as fh:
        json.dump(prev, fh, ensure_ascii=False, indent=1)
    print("done", len(results))


if __name__ == "__main__":
    main()
