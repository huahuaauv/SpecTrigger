#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# S2 scan: observe only. One pass over the snapshot tree per entry;
# every condition gets an observation record, the judge decides elsewhere.
import json, os, re, sys, zipfile, time

ROOT = r'D:\4'
FC = os.path.join(ROOT, 'src')
CARDS = os.path.join(FC, 'cards')
OBS = os.path.join(FC, 'obs')
SKIP_DIRS = {'.git', 'target', 'build', 'node_modules', '.gradle', '.idea', 'dist',
             '.mvn', 'site', 'docs', '.github'}
# Test trees are not product code: a probe that only matches inside them has not shown
# that the caller is reachable in a deployed path.  Kept as a separate set so the policy
# is visible and reversible in one place.
TEST_DIRS = {'test', 'tests', '__tests__', 'testdata', 'test-data', 'testresources',
             'test-resources', 'testsuite', 'testing', 'src/test'}
TEST_FILE = re.compile(r'(^test_.*\.py$)|(.*_test\.py$)|(.*Tests?\.java$)|(.*IT\.java$)|'
                       r'(.*\.(test|spec)\.[jt]sx?$)|(.*Tests?\.(kt|scala|groovy)$)')
BIN_EXT = ('.jar', '.class', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.woff', '.woff2',
           '.ttf', '.eot', '.zip', '.gz', '.tar', '.tgz', '.pdf', '.so', '.dll', '.exe',
           '.dylib', '.bin', '.parquet', '.avro', '.orc', '.mp3', '.mp4', '.pyc', '.pkl')
MAX_HITS = 12
MAX_BYTES = 2 * 1024 * 1024
LINE_CAP = 400          # truncate pathological single lines before regex work
FILE_BUDGET = 3.0       # seconds per (file, condition-set) before we move on

SRC_ANY = ('.java', '.kt', '.scala', '.groovy', '.py', '.js', '.ts', '.xml', '.yml',
           '.yaml', '.properties', '.toml', '.cfg', '.ini', '.json', '.gradle', '.txt', '.md')

LONG = re.compile(r'[^\n]{%d,}' % LINE_CAP)

# Source files where "the library is used here" is meaningful (build scripts excluded:
# declaring a dependency is not using it).
PROG_EXT = ('.java', '.kt', '.scala', '.groovy', '.py', '.js', '.jsx', '.ts', '.tsx',
            '.go', '.rb', '.php', '.cs', '.c', '.cc', '.cpp', '.h', '.hpp', '.rs', '.swift')
GEN = {'core', 'common', 'http', 'java', 'client', 'server', 'base', 'util', 'codec',
       'api', 'impl', 'annotations', 'parent', 'bom', 'spi', 'ext', 'starter', 'test',
       'tests', 'main', 'module', 'modules', 'plugin', 'plugins', 'runtime', 'engine'}
STOP = {'source', 'pipeline', 'identified', 'component', 'could', 'with', 'from', 'line',
        'same', 'using', 'only', 'when', 'that', 'this', 'vulnerable', 'affected', 'org',
        'apache', 'com', 'net', 'the', 'and', 'for', 'not', 'shaded', 'through'}
COORD = re.compile(r'[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+')
BARE = re.compile(r'[A-Za-z][A-Za-z0-9_.\-]{2,}')


def wide_tokens(component):
    """Library identity tokens used only as an "is this dependency wired in at all" probe.

    Kept deliberately narrow: the artifact id (plus long hyphen/dot segments of it) or,
    for bare-name components, the name itself.  Group prefixes such as org/apache would
    match every licence header and make the probe meaningless.
    """
    toks = set()
    if not component or 'no component could be identified' in component.lower():
        return toks
    coords = COORD.findall(component)
    if coords:
        for c in coords:
            art = c.split(':', 1)[1]
            toks.add(art)
            for seg in re.split(r'[-.]', art):
                if len(seg) >= 5 and seg.lower() not in GEN and seg.lower() not in STOP:
                    toks.add(seg)
    else:
        word = component.strip()
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_.\-]{1,}', word) and word.lower() not in STOP:
            toks.add(word)          # bare package name, e.g. h11 / pypdf / pyOpenSSL
        for m in BARE.findall(component):
            if len(m) >= 4 and m.lower() not in GEN and m.lower() not in STOP:
                toks.add(m)
    return {t for t in toks if len(t) >= 3 and re.search(r'[A-Za-z]', t)}


HASH_COMMENT = ('.py', '.rb', '.sh', '.yml', '.yaml', '.toml', '.cfg', '.ini', '.properties',
                '.gradle', '.txt', '.conf', '.pl', '.ps1')
SLASH_COMMENT = ('.java', '.kt', '.scala', '.groovy', '.js', '.jsx', '.ts', '.tsx', '.go',
                 '.cs', '.c', '.cc', '.cpp', '.h', '.hpp', '.rs', '.swift', '.php')


def classify(fn, line, pos):
    """Coarse read of where a match sits: 'comment', 'string' or 'code'.

    Heuristic on purpose: the point is only to keep a comment that happens to name an
    identifier from being read as the guard being present in code.  Anything doubtful is
    reported as 'code', which is the conservative direction for a grep_absent probe.
    """
    low = fn.lower()
    head = line[:pos]
    if low.endswith(SLASH_COMMENT):
        if head.rfind('//') >= 0 and head.rfind('//') > max(head.rfind('"'), head.rfind("'")):
            return 'comment'
        if line.strip().startswith(('*', '/*', '*/', '* ')):
            return 'comment'
        if head.rfind('/*') > head.rfind('*/'):
            return 'comment'
    elif low.endswith(HASH_COMMENT):
        if head.rfind('#') >= 0 and head.rfind('#') > max(head.rfind('"'), head.rfind("'")):
            return 'comment'
    nq = head.count('"') + head.count("'")
    if nq % 2 == 1:
        return 'string'
    return 'code'


def sniff(fn, rel):
    low = fn.lower()
    if low == 'pom.xml' or low.endswith('.gradle') or low.endswith('.gradle.kts'):
        return 'build'
    if low.startswith('requirements') and low.endswith('.txt'):
        return 'build'
    if low in ('pyproject.toml', 'setup.py', 'setup.cfg', 'poetry.lock', 'pipfile', 'environment.yml'):
        return 'build'
    if low in ('package.json',):
        return 'build'
    for e in SRC_ANY:
        if low.endswith(e):
            return 'src'
    return None


def scan(root, probes, wtoks=None):
    wtoks = sorted(wtoks or ())
    wide = {t: {'n_files': 0, 'n_build': 0} for t in wtoks}
    wlow = [(t, t.lower()) for t in wtoks]
    rxs, exts = {}, {}
    for cid, pr in probes.items():
        if pr.get('channel') not in ('grep_present', 'grep_absent', 'config_surface'):
            continue
        try:
            rxs[cid] = re.compile(pr.get('pattern') or '')
        except re.error:
            rxs[cid] = None
        exts[cid] = tuple(pr.get('exts') or ())
    hits = {cid: [] for cid in rxs}
    files_seen = 0
    build_files = []
    slow = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d.lower() not in SKIP_DIRS and d.lower() not in TEST_DIRS]
        for fn in filenames:
            if TEST_FILE.match(fn):
                continue
            files_seen += 1
            kind = sniff(fn, dirpath)
            if kind == 'build' and len(build_files) < 120:
                build_files.append(os.path.relpath(os.path.join(dirpath, fn), root).replace('\\', '/'))
            active = [cid for cid in rxs if rxs[cid] is not None
                      and (not exts[cid] or fn.lower().endswith(exts[cid]))
                      and len(hits[cid]) < MAX_HITS]
            low = fn.lower()
            is_prog = low.endswith(PROG_EXT)
            want_wide = bool(wlow) and (is_prog or kind == 'build')
            if not active and not want_wide:
                continue
            if fn.lower().endswith(BIN_EXT):
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root).replace('\\', '/')
            try:
                lim = MAX_BYTES if any(exts[c] for c in active) else 1024 * 1024
                if os.path.getsize(path) > lim:
                    continue
                with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
                    txt = LONG.sub(lambda m: m.group(0)[:LINE_CAP], fh.read())
            except OSError:
                continue
            del lim
            if want_wide:
                tl = txt.lower()
                for tok, lt in wlow:
                    if lt in tl:
                        wide[tok]['n_build' if kind == 'build' else 'n_files'] += 1
            for cid in active:
                if len(hits[cid]) >= MAX_HITS:
                    continue
                room = MAX_HITS - len(hits[cid])
                t0 = time.monotonic()
                try:
                    for m in rxs[cid].finditer(txt):
                        st = m.start()
                        ls = txt.rfind('\n', 0, st) + 1
                        le = txt.find('\n', st)
                        if le < 0:
                            le = len(txt)
                        hits[cid].append({'file': rel,
                                          'line': txt.count('\n', 0, st) + 1,
                                          'text': txt[ls:le].strip()[:180],
                                          'at': classify(fn, txt[ls:le], st - ls)})
                        if len(hits[cid]) >= MAX_HITS:
                            break
                        if time.monotonic() - t0 > FILE_BUDGET:
                            slow.append(rel)
                            break
                except Exception:
                    slow.append(rel)
    if slow:
        print('   slow/capped on %d file(s), e.g. %s' % (len(slow), slow[:2]), flush=True)
    return {'files_seen': files_seen, 'hits': hits, 'build_files': build_files,
            'wide': wide}


def find_jars(root, limit=40):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in ('.git', 'node_modules', '.gradle', '.idea')]
        for fn in filenames:
            if fn.lower().endswith('.jar'):
                out.append(os.path.join(dirpath, fn))
                if len(out) >= limit:
                    return out
    return out


def jar_classes(jar, limit=40000):
    names = set()
    try:
        with zipfile.ZipFile(jar) as zf:
            for n in zf.namelist()[:limit]:
                if n.endswith('.class'):
                    names.add(n[:-6].replace('/', '.'))
    except Exception:
        pass
    return names


def do_one(job):
    eid, root, component = job
    t0 = time.time()
    out_path = os.path.join(OBS, eid + '.obs.json')
    card = json.load(open(os.path.join(CARDS, eid + '.card.json'), encoding='utf-8'))
    probes = {}
    for c in card['conditions']:
        probes[c['id']] = c.get('gauge') or {}
    res = scan(root, probes, wide_tokens(component))
    jars = find_jars(root)
    res['jars'] = [os.path.relpath(j, root).replace('\\', '/') for j in jars]
    if any(p.get('channel') == 'bytecode' for p in probes.values()):
        cls = set()
        for j in jars[:4]:
            cls |= jar_classes(j)
        res['jar_classes'] = sorted(cls)[:5000]
    res['task'] = eid
    res['snapshot'] = root
    json.dump(res, open(out_path, 'w', encoding='utf-8'), ensure_ascii=False)
    return (eid, res['files_seen'], {k: len(v) for k, v in res['hits'].items()},
            len(jars), round(time.time() - t0, 1))


def main():
    os.makedirs(OBS, exist_ok=True)
    man = json.load(open(os.path.join(FC, 'manifest.json'), encoding='utf-8'))
    by_id = {m['id']: m for m in man}
    only = sys.argv[1] if len(sys.argv) > 1 else '-'
    shard = sys.argv[2] if len(sys.argv) > 2 else '0/1'
    si, sn = (int(x) for x in shard.split('/'))
    todo = sorted(f[:-10] for f in os.listdir(CARDS) if f.endswith('.card.json'))
    if only != '-':
        want = [w for w in only.split(',') if w]
        todo = [i for i in todo if any(w in i for w in want)]
    todo = [i for k, i in enumerate(todo) if k % sn == si]
    if os.environ.get('RESCAN') != '1':
        todo = [i for i in todo if not os.path.exists(os.path.join(OBS, i + '.obs.json'))]
    print('todo %d' % len(todo), flush=True)
    for k, eid in enumerate(todo, 1):
        try:
            e, nf, hits, nj, secs = do_one((eid, by_id[eid]['snapshot'],
                                             by_id[eid].get('component') or ''))
            print('[%d/%d] %s files=%d hits=%s jars=%d %.1fs' %
                  (k, len(todo), e, nf, hits, nj, secs), flush=True)
        except Exception as ex:
            print('[ERR] %s %r' % (eid, ex), flush=True)
    print('done', len(todo), flush=True)


VSEG = re.compile(r'[0-9]+|[A-Za-z]+')
RANK = {'ALPHA': 0, 'BETA': 1, 'M': 2, 'RC': 3, 'SNAPSHOT': 4, '': 5, 'GA': 5,
        'RELEASE': 5, 'FINAL': 5}


def vkey(v):
    out = []
    for s in VSEG.findall((v or '').strip()):
        if s.isdigit():
            out.append((0, int(s), ''))
        else:
            out.append((1, 0, s.upper()))
    return out


def vcmp(a, b):
    A, B = vkey(a), vkey(b)
    for i in range(max(len(A), len(B))):
        x = A[i] if i < len(A) else (0, 0, '')
        y = B[i] if i < len(B) else (0, 0, '')
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1
        if x[0] == 0:
            if x[1] != y[1]:
                return -1 if x[1] < y[1] else 1
        else:
            rx, ry = RANK.get(x[2], 4), RANK.get(y[2], 4)
            if rx != ry:
                return -1 if rx < ry else 1
            if x[2] != y[2]:
                return -1 if x[2] < y[2] else 1
    return 0


# ---------------------------------------------------------------- advisory ranges
# The entry's affected_range field is prose ("2.6 is the last affected version in
# [2.0, 2.6]").  OSV carries the machine-readable facts.  Both are evaluated; an
# exclusion is only trusted when they agree, because a disagreement means the static
# layer cannot say which version mapping is right, and unknown must not degrade.

BRACKET = re.compile(r'\[\s*([0-9][0-9A-Za-z_.\-]*)\s*,\s*([0-9][0-9A-Za-z_.\-]*)\s*([\]\)])')
OPCMP = re.compile(r'(>=|<=|==|>|<)\s*([0-9][0-9A-Za-z_.\-]*)')
THRU = re.compile(r'\b(?:through|to)\b\s*([0-9][0-9A-Za-z_.\-]*)')
LASTAFF = re.compile(r'last[_ ]affected\s*[=:]?\s*([0-9][0-9A-Za-z_.\-]*)')
FIXEDV = re.compile(r'fixed\s*[=:]\s*([0-9][0-9A-Za-z_.\-]*)')
CLEAN_VER = re.compile(r'^[vV]?[0-9][0-9A-Za-z_.\-]*$')


def vnorm(v):
    v = (v or '').strip()
    return v[1:] if v[:1] in ('v', 'V') and v[1:2].isdigit() else v


def spec_eval(ver, spec):
    """Parse the prose range conservatively -> True / False / None."""
    if not spec or not ver:
        return None
    s = spec.replace('\u2013', '-')
    hit = None
    m = BRACKET.search(s)
    if m:
        lo, hi, close = m.group(1), m.group(2), m.group(3)
        ok = vcmp(ver, lo) >= 0 and (vcmp(ver, hi) <= 0 if close == ']' else vcmp(ver, hi) < 0)
        hit = ok if hit is None else (hit and ok)
    ops = OPCMP.findall(s)
    if ops:
        for op, b in ops:
            c = vcmp(ver, b)
            ok = {'>=': c >= 0, '<=': c <= 0, '>': c > 0, '<': c < 0, '==': c == 0}[op]
            hit = ok if hit is None else (hit and ok)
    if hit is None:
        m = THRU.search(s)
        if m:
            hit = vcmp(ver, m.group(1)) <= 0
    if hit is None:
        m = LASTAFF.search(s)
        if m:
            hit = vcmp(ver, m.group(1)) <= 0
    if hit is None:
        m = FIXEDV.search(s)
        if m:
            hit = vcmp(ver, m.group(1)) < 0
    return hit


def flat_events(events):
    """Flatten OSV events (CPE-wrapped ranges nest a 'range' list) into a stream."""
    out = []
    for e in events or ():
        if not isinstance(e, dict):
            continue
        if isinstance(e.get('range'), list):
            out.extend(flat_events(e['range']))
            continue
        for k in ('introduced', 'fixed', 'last_affected', 'limit'):
            if isinstance(e.get(k), str):
                out.append({k: e[k]})
                break
    return out


def event_eval(ver, flat):
    """Standard OSV range semantics over a flattened event stream -> True / False."""
    intro = None
    for e in flat or ():
        if 'introduced' in e:
            intro = e['introduced']
        elif 'fixed' in e:
            if intro is not None and vcmp(ver, intro) >= 0 and vcmp(ver, e['fixed']) < 0:
                return True
            intro = None
        elif 'last_affected' in e:
            if intro is not None and vcmp(ver, intro) >= 0 and vcmp(ver, e['last_affected']) <= 0:
                return True
            intro = None
    if intro is not None and vcmp(ver, intro) >= 0:
        return True
    return False


def vers_eval(ver, versions):
    """Membership in an explicit OSV version list -> True / False / None (untrustworthy)."""
    if not versions:
        return None
    vv = [vnorm(x) for x in versions]
    if vnorm(ver) in vv:
        return True
    if not all(CLEAN_VER.match(x or '') for x in versions):
        return None          # list is polluted by tag/sha noise, do not certify absence
    return False


def advisory_eval(ver, spec, osv):
    """Combine both sources. Returns (True|False|None, note)."""
    flat = (osv or {}).get('flat_events') or []
    vers = (osv or {}).get('versions') or []
    a = spec_eval(ver, spec)
    b = event_eval(ver, flat) if flat else None
    if b is None:
        b = vers_eval(ver, vers)
        bs = 'osv-versions'
    else:
        bs = 'osv-events'
    if a is None:
        return b, bs + ' only' if b is not None else 'no usable range in either source'
    if b is None:
        return a, 'entry range only'
    if a == b:
        return a, 'entry range and ' + bs + ' agree'
    return None, 'sources disagree (entry range says %s, %s says %s)' % (
        'affected' if a else 'clear', bs, 'affected' if b else 'clear')


def in_range(ver, spec):
    'True / False / None (undecidable)'
    if not spec or not ver:
        return None
    hit = False
    for part in spec.split(','):
        part = part.strip()
        m = re.match(r'(>=|<=|>|<|==|=)\s*([0-9][0-9A-Za-z_.\-]*)', part)
        if not m:
            continue
        hit = True
        op, b = m.group(1), m.group(2)
        c = vcmp(ver, b)
        ok = {'>=': c >= 0, '<=': c <= 0, '>': c > 0, '<': c < 0,
              '==': c == 0, '=': c == 0}[op]
        if not ok:
            return False
    return True if hit else None


if __name__ == '__main__':
    main()
