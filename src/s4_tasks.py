
# S11 - build S3b task descriptors generically (no per-case configuration).
# Inputs : S0 corpus, S1 cards, S2 observations, S2 resolved versions, local env pool.
# Output : dyn_tasks.json
import json, os, re, sys
sys.path.insert(0, r"D:\4\src")
from s2_scan import vcmp

ROOT = r"D:\4\src"
LIBS = os.path.join(ROOT, "s3b", "pylibs")
M2 = r"C:\Users\25114\.m2\repository"
PLACEHOLDER = "no component could be identified"
COORD = re.compile(r"[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+")


def py_index():
    idx = {}
    if not os.path.isdir(LIBS):
        return idx
    for d in sorted(os.listdir(LIBS)):
        p = os.path.join(LIBS, d)
        if not os.path.isdir(p):
            continue
        for sub in os.listdir(p):
            if sub.endswith(".dist-info"):
                md = os.path.join(p, sub, "METADATA")
                if os.path.exists(md):
                    name = ver = None
                    req = []
                    for line in open(md, encoding="utf-8", errors="replace"):
                        if line.startswith("Name: ") and not name:
                            name = line[6:].strip()
                        elif line.startswith("Version: ") and not ver:
                            ver = line[9:].strip()
                        elif line.startswith("Requires-Dist: "):
                            req.append(line[15:].strip())
                    if name and ver:
                        idx.setdefault((name.lower(), ver), {"dir": d, "req": req})
                break
    return idx


def jar_of(coord, ver):
    g, a = coord.split(":", 1)
    return os.path.join(M2, g.replace(".", "\\"), a, ver, "%s-%s.jar" % (a, ver))


def pom_of(coord, ver):
    g, a = coord.split(":", 1)
    return os.path.join(M2, g.replace(".", "\\"), a, ver, "%s-%s.pom" % (a, ver))


DEPRE = re.compile(r"<dependency>(.*?)</dependency>", re.S)


def sub_prop(s, props, depth=0):
    if depth > 4:
        return s
    for k in re.findall(r"\$\{([^}]+)\}", s):
        if k in props:
            s = s.replace(" + k + ", sub_prop(props[k], props, depth + 1))
    return s


MAXJARS = 24


def coord_versions(coord):
    if ":" not in coord:
        return []
    g, a = coord.split(":", 1)
    d = os.path.join(M2, g.replace(".", "\\"), a)
    if not os.path.isdir(d):
        return []
    return sorted(v for v in os.listdir(d) if os.path.isdir(os.path.join(d, v)))


def pom_deps(coord, ver, seen=None, out=None, depth=0):
    if seen is None:
        seen = set()
    if out is None:
        out = []
    key = (coord, ver)
    if key in seen or depth > 2 or len(out) > MAXJARS:
        return out
    seen.add(key)
    p = pom_of(coord, ver)
    if not os.path.exists(p):
        return out
    txt = open(p, encoding="utf-8", errors="replace").read()
    props = dict(re.findall(r"<([A-Za-z0-9_.\-]+)>([^<]*)</\1>", txt))
    for blk in DEPRE.findall(txt):
        def f(tag):
            m = re.search(r"<%s>([^<]*)</%s>" % (tag, tag), blk)
            return sub_prop(m.group(1).strip(), props) if m else ""
        g, a, v = f("groupId"), f("artifactId"), f("version")
        sc = f("scope")
        if not (g and a) or sc in ("test", "provided", "system"):
            continue
        if not v or "$" in v or "[" in v:
            vv = coord_versions(g + ":" + a)
            v = vv[-1] if vv else ""
        if not v:
            continue
        j = jar_of(g + ":" + a, v)
        if os.path.exists(j) and j not in out:
            out.append(j)
            pom_deps(g + ":" + a, v, seen, out, depth + 1)
    return out


def pool_java(coord):
    if ":" not in coord:
        return []
    g, a = coord.split(":", 1)
    d = os.path.join(M2, g.replace(".", "\\"), a)
    if not os.path.isdir(d):
        return []
    out = []
    for v in os.listdir(d):
        if os.path.isdir(os.path.join(d, v)) and os.path.exists(jar_of(coord, v)):
            out.append(v)
    return out


def pool_py(name, pidx):
    return sorted(v for (n, v) in pidx if n == name.lower())


def pick_affected(vers, fixed):
    """Highest pool version that is strictly below the fixed version (a vulnerable one)."""
    if not vers:
        return None
    good = []
    for v in vers:
        if fixed and fixed not in ("", "?", "unknown"):
            c = vcmp(v, fixed)
            if c is not None and c >= 0:
                continue
        good.append(v)
    if not good:
        return None
    best = good[0]
    for v in good[1:]:
        if vcmp(v, best) == 1:
            best = v
    return best


def layer_text(txt):
    m = re.search(r"### advisory prose\n(.*?)(?:\n### |\Z)", txt, re.S)
    return (m.group(1) if m else txt).strip()[:1400]


def corpus_root(eid):
    return os.path.join(ROOT, "corpus", eid, "upstream.txt")


def read_json(p, default=None):
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def usages_of(eid, card, obs, limit=8):
    """Real call sites of the library inside the downstream project."""
    hits = (obs or {}).get("hits") or {}
    out = []
    seen = set()
    for c in (card or {}).get("conditions") or []:
        if not c.get("decisive"):
            continue
        if c.get("gauge", {}).get("channel") not in ("grep_present", "grep_absent", "config_surface"):
            continue
        for h in hits.get(c.get("id")) or []:
            if h.get("at") != "code":
                continue
            key = (h.get("file"), h.get("line"))
            if key in seen:
                continue
            seen.add(key)
            txt = (h.get("text") or "").strip()[:150]
            out.append("%s:%s  %s" % (h.get("file"), h.get("line"), txt))
            if len(out) >= limit:
                return out
    return out



def classpath_of(coord, ver):
    """Resolve the compile classpath the way a downstream project would get it.

    Walking pom.xml files inside the local repository only sees dependencies that are
    declared with a literal version; everything a parent pom or a BOM manages is missed,
    and the resulting one-jar classpath cannot even link the library.  Maven resolves the
    real closure for a throw-away pom that declares exactly this one dependency.
    """
    try:
        import s12_cp
        jars, mode, err = s12_cp.resolve(coord, ver)
        if jars:
            return [s12_cp.rel(j) for j in jars[:80]]
    except Exception as exc:  # pragma: no cover
        print("classpath resolution failed for %s: %s" % (coord, exc))
    return [os.path.relpath(jar_of(coord, ver), M2)]


def main():
    gate = json.load(open(os.path.join(ROOT, "gate.json"), encoding="utf-8"))
    resolved = read_json(os.path.join(ROOT, "resolved.json"), {}) or {}
    man = {m["id"]: m for m in read_json(os.path.join(ROOT, "manifest.json"), []) or []}
    cards_dir = os.path.join(ROOT, "cards")
    obs_dir = os.path.join(ROOT, "obs")
    pidx = py_index()
    rebuild = os.environ.get("REBUILD", "").strip() == "1"
    have = set()
    if not rebuild:
        for p in (os.path.join(ROOT, "dyn_summary.json"),
                  os.path.join(ROOT, "s3b_llm", "s3b_summary.json")):
            have |= set(read_json(p, {}) or {})
    out, skipped = [], []
    for eid, g in sorted(gate.items()):
        # entries the static layer left open, plus entries it declared exploitable
        # without any dynamic evidence behind that claim (those must be tested too,
        # otherwise a wrong static 'exploitable' would never be corrected)
        open_static = g.get("verdict") == "suspend"
        unbacked_positive = (g.get("path") == "passthrough"
                             and g.get("verdict") == "exploitable")
        if not (open_static or unbacked_positive):
            continue
        if eid in have:
            skipped.append((eid, "already has dynamic evidence"))
            continue
        m = man.get(eid) or {}
        comp = (m.get("component") or "").strip()
        fixed = (m.get("fixed") or "").strip()
        if not comp or PLACEHOLDER in comp:
            skipped.append((eid, "no identifiable component"))
            continue
        mc = COORD.search(comp)
        coord = mc.group(0) if mc else ""
        # a BOM or a parent pom is not a runnable artifact: the thing to test is the
        # module it manages, so drop the packaging suffix and look for that jar instead
        if coord:
            g0, a0 = coord.split(':', 1)
            for suf in ('-bom', '-parent', '-dependencies'):
                if a0.endswith(suf) and g0 + ':' + a0[:-len(suf)]:
                    coord = g0 + ':' + a0[:-len(suf)]
                    break
        card = read_json(os.path.join(cards_dir, eid + ".card.json"), {}) or {}
        obs = read_json(os.path.join(obs_dir, eid + ".obs.json"), {}) or {}
        # version: prefer what the project actually declares, else an affected version from the pool
        r = (resolved.get(eid) or {}).get("deps") or {}
        ver = None
        art_used = coord or comp
        for cid, d in sorted(r.items()):
            vs = d.get("versions") or []
            art = (d.get("artifact") or "").strip()
            if len(vs) == 1 and art and (not coord or art == coord):
                ver, art_used = vs[0], art
                break
        env = None
        if coord and (not coord or ":" in coord):
            pv = pool_java(coord)
            if not ver:
                ver = pick_affected(pv, fixed)
            if ver and os.path.exists(jar_of(coord, ver)):
                env = {"lang": "java", "jars": classpath_of(coord, ver)}
        if env is None:
            name = (coord.split(":")[-1] if coord else comp).strip().lower()
            pv = pool_py(name, pidx)
            if not ver:
                ver = pick_affected(pv, fixed)
            hit = pidx.get((name, ver)) if ver else None
            if hit:
                dirs = [hit["dir"]]
                for rq in hit["req"]:
                    nm = re.split(r"[\s<>=!~;\[]", rq, 1)[0].strip().lower()
                    for (pn, pv2), v in pidx.items():
                        if pn == nm and v["dir"] not in dirs:
                            dirs.append(v["dir"])
                            break
                env = {"lang": "python", "pypath": dirs}
        if env is None:
            skipped.append((eid, "no runnable env for %s" % (coord or comp)))
            continue
        us = usages_of(eid, card, obs)
        und = [c for c in card.get("conditions") or []
               if c.get("decisive") and c.get("gauge", {}).get("channel")
               in ("grep_present", "grep_absent", "config_surface", "bytecode")]
        surface = " | ".join((c.get("text") or "").strip()[:120] for c in und[:3])
        txt = open(corpus_root(eid), encoding="utf-8").read() if os.path.exists(corpus_root(eid)) else ""
        t = {"eid": eid, "component": coord or comp, "cve": (re.search(r"CVE-\d{4}-\d{4,7}", eid).group(0)
                                                            if re.search(r"CVE-\d{4}-\d{4,7}", eid) else comp),
             "version": ver, "fixed": fixed or "unknown",
             "advisory": layer_text(txt), "surface": surface or "the advisory surface",
             "usages": us, "mode": "replay" if us else "discover"}
        t.update(env)
        out.append(t)
    json.dump(out, open(os.path.join(ROOT, "dyn_tasks.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print("tasks built:", len(out), " skipped:", len(skipped))
    for t in out:
        print("  %-52s %-42s %-10s %-6s u=%d" % (t["eid"][:52], t["component"][:42],
                                                 t["version"], t.get("mode"), len(t.get("usages") or [])))
    print("--- skipped ---")
    for e, why in skipped:
        print("  %-52s %s" % (e[:52], why))


main()


if __name__ == '__main__':
    main()
