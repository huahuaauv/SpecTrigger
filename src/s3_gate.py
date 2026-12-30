# -*- coding: utf-8 -*-
"""S5 gate: which static verdicts may stand as a terminal exclusion, and which must be
handed to the dynamic stage instead.

Rationale: a static exclusion is only honest when the static layer actually looked at the
code that would exercise the vulnerable component.  Two ways that can fail:

  * the advisory-derived API probe did not match, while the project demonstrably uses the
    library (grep_present closed_enumeration -> not_satisfied).  That is a limit of the
    probe, not a property of the project;
  * a guard probe matched, but only in files that never touch the library, so "the guard
    is present" rests on text that has nothing to do with the vulnerable path.

Both are escalated to unknown (verdict -> suspend) so they enter S3b: the same
"unknown never degrades" rule the static layer already applies to advisory text, now
applied to the scanner's own reach.
"""
import json, os, sys

FC = r'D:\4\src'
REPOS = r'D:\4\dataset\benchmark\repos'
POSITIVE = ('exploitable', 'exploitable_if_enabled')
sys.path.insert(0, FC)
from s2_scan import wide_tokens

MAX_FILES = 80
MAX_BYTES = 2 * 1024 * 1024


def norm_label(t):
    return 'exploitable' if t in POSITIVE else (t or 'not_exploitable')


def wide_counts(obs):
    wide = (obs or {}).get('wide') or {}
    nprog = sum((d.get('n_files') or 0) for d in wide.values())
    nbld = sum((d.get('n_build') or 0) for d in wide.values())
    top = sorted(((t, (d.get('n_files') or 0), (d.get('n_build') or 0)) for t, d in wide.items()),
                 key=lambda x: -((x[1] or 0) * 10 + (x[2] or 0)))[:4]
    return nprog, nbld, top


def colocation(eid, hits, toks):
    """How many of the probe-hit files also reference the component?

    Returns (n_files_total, n_files_colocated) or None when the component identity is
    unknown and the question cannot be asked at all.
    """
    if not toks:
        return None
    files = sorted({h['file'] for h in (hits or [])})[:MAX_FILES]
    if not files:
        return (0, 0)
    root = os.path.join(REPOS, MAN[eid]['snapshot'].replace('/', os.sep))
    low = [t.lower() for t in toks]
    n_ok = 0
    for rel in files:
        p = os.path.join(root, rel.replace('/', os.sep))
        try:
            if os.path.getsize(p) > MAX_BYTES:
                continue
            with open(p, encoding='utf-8', errors='ignore') as fh:
                t = fh.read().lower()
        except OSError:
            continue
        if any(tk in t for tk in low):
            n_ok += 1
    return (len(files), n_ok)


def dep_gate(res):
    """Is a dependency-identity exclusion safe to stand?

    A declared single version genuinely outside the advisory range is a real exclusion; a
    version that only exists inside a BOM, or several competing versions, is not something
    the static layer can settle.
    """
    if not res or not res.get('versions'):
        return True, 'artifact not declared: nothing to compare, the exclusion rests elsewhere'
    hows = set()
    for c in (res.get('candidates') or []):
        h = c.get('how') or ''
        hows.add('managed' if h.startswith('managed') else 'declared')
    if len(res['versions']) > 1:
        return False, '%d competing versions resolved (%s)' % (
            len(res['versions']), ','.join(res['versions'][:4]))
    if hows == {'managed'}:
        return False, ('the only version seen lives in a dependencyManagement / BOM block (%s); '
                       'the module that pulls it in may override it'
                       % ','.join(res['versions'][:2]))
    return True, 'single declared version %s' % ','.join(res['versions'][:2])


def escalate(eid, verdict_rec, obs, dep, toks):
    """(new_verdict, reason, path).  path: static-ok | dynamic | passthrough."""
    v = verdict_rec.get('verdict')
    if v != 'not_exploitable':
        return v, 'carried over from static stage', 'passthrough'
    drv = None
    for c in verdict_rec['conditions']:
        if c['id'] == verdict_rec.get('driver'):
            drv = c
    if not drv:
        return 'not_exploitable', 'no decisive driver', 'static-ok'
    ch, st = drv.get('channel'), drv.get('status')

    if ch == 'dep_version':
        ok, why = dep_gate(dep)
        if not ok:
            return 'suspend', 'gate: ' + why, 'dynamic'
        return 'not_exploitable', 'dependency identity confirmed: ' + why, 'static-ok'

    if ch in ('grep_present', 'config_surface') and st == 'not_satisfied':
        nprog, nbld, top = wide_counts(obs)
        if nprog > 0:
            return ('suspend',
                    'gate: the library is used in %d program file(s) (%s) but the advisory API '
                    'probe never matched, so the entry point was not excluded'
                    % (nprog, ', '.join('%s x%d' % (t, n) for t, n, _ in top)), 'dynamic')
        if nbld > 0:
            return ('not_exploitable',
                    'library named only in build files (%s), never in program code'
                    % ', '.join(t for t, _, _ in top), 'static-ok')
        return 'not_exploitable', 'the component is absent from the snapshot as well', 'static-ok'

    if ch == 'grep_absent' and st == 'not_satisfied':
        guard = drv.get('guard_hits')
        if guard is not None and guard.get('code_hits', 0) == 0:
            return ('suspend',
                    'gate: all %d probe hit(s) sit in comments or string literals; '
                    'guard absence was never established in code' % guard.get('text_hits', 0),
                    'dynamic')
        col = colocation(eid, drv.get('hits') or obs.get('hits', {}).get(drv['id']), toks)
        if col is None:
            return ('suspend',
                    'gate: the component identity is unknown, so "the guard is present" cannot be '
                    'tied to the vulnerable path', 'dynamic')
        n_all, n_col = col
        if n_col == 0:
            return ('suspend',
                    'gate: the guard probe matched in %d file(s) but none of them references the '
                    'component, so the guard was matched outside the vulnerable path'
                    % n_all, 'dynamic')
        return ('not_exploitable',
                'the guard is present in %d of %d hit file(s) that do reference the component'
                % (n_col, n_all), 'static-ok')

    if ch == 'bytecode':
        nprog, nbld, top = wide_counts(obs)
        if nprog > 0 or nbld > 0:
            return 'suspend', 'gate: class absent from jars but the library is referenced', 'dynamic'
        return 'not_exploitable', 'no bytecode and no reference', 'static-ok'

    return 'not_exploitable', 'channel %r carries no gate' % ch, 'static-ok'


def main():
    global MAN
    MAN = {m['id']: m for m in json.load(open(os.path.join(FC, 'manifest.json'), encoding='utf-8'))}
    rp = os.path.join(FC, 'resolved.json')
    resolved = json.load(open(rp, encoding='utf-8')) if os.path.exists(rp) else {}
    out = {}
    for eid in sorted(MAN):
        vp = os.path.join(FC, 'verdicts', eid + '.verdict.json')
        if not os.path.exists(vp):
            continue
        v = json.load(open(vp, encoding='utf-8'))
        op = os.path.join(FC, 'obs', eid + '.obs.json')
        obs = json.load(open(op, encoding='utf-8')) if os.path.exists(op) else {}
        dep = (resolved.get(eid) or {}).get('deps', {})
        toks = wide_tokens(MAN[eid].get('component') or '')
        drv = [c for c in v['conditions'] if c['id'] == v.get('driver')]
        dd = dep.get(drv[0]['id']) if drv else None
        nv, why, path = escalate(eid, v, obs, dd, toks)
        out[eid] = {'task': eid, 'label': norm_label(MAN[eid]['type']), 'type': MAN[eid]['type'],
                    'static_verdict': v['verdict'], 'static_driver': v.get('driver'),
                    'verdict': nv, 'gate_reason': why, 'path': path,
                    'enters_s3b': nv in ('exploitable', 'suspend')}
    json.dump(out, open(os.path.join(FC, 'gate.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)
    import collections
    print(collections.Counter((r['static_verdict'], r['verdict']) for r in out.values()))
    print(collections.Counter(r['path'] for r in out.values()))
    print(collections.Counter((r['label'], r['verdict']) for r in out.values()))


MAN = {}

if __name__ == '__main__':
    main()
