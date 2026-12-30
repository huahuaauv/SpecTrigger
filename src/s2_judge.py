#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# S2 judge: observations -> three-state verdict. Program decides, model never does.
#   any decisive not_satisfied -> not_exploitable (that condition is the evidence)
#   else any decisive unknown  -> suspend (bucket: tool vs evidence)
#   else                       -> exploitable
# unknown is never coerced downward. Non-decisive conditions are audit only.
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s2_scan import vcmp, in_range, advisory_eval

ROOT = r'D:\4'
FC = os.path.join(ROOT, 'src')
CARDS = os.path.join(FC, 'cards')
OBS = os.path.join(FC, 'obs')
VERD = os.path.join(FC, 'verdicts')
SAT, UNSAT, UNK = 'satisfied', 'not_satisfied', 'unknown'


def obs_dep(res, spec, fixed, osv=None):
    """Compare the resolved version against the advisory range."""
    if not res or not res.get('versions'):
        return UNK, (res or {}).get('why', 'artifact not declared')[:110], None
    vs = res['versions']
    if osv is not None:
        r = [advisory_eval(v, spec, osv) for v in vs]
        inr = [x[0] for x in r]
        note = r[0][1] if r else ''
        if any(x is True for x in inr) and note.startswith('sources disagree'):
            # the two sources contradict each other for this very version: we do not know
            # which one to believe, so the version comparison settles nothing.
            return UNK, 'resolves to %s; %s -> not comparable' % (','.join(vs[:3]), note), None
        if any(x is True for x in inr):
            hit = [v for v, x in zip(vs, inr) if x is True]
            return SAT, 'resolves to %s; %s' % (','.join(hit[:3]), note), None
        if inr and all(x is False for x in inr):
            return UNSAT, 'resolves to %s; %s -> outside' % (','.join(vs[:3]), note), None
        return UNK, 'resolves to %s; %s -> not comparable' % (','.join(vs[:3]), note), None
    inr = [v for v in vs if in_range(v, spec)]
    if any(inr):
        return SAT, 'resolves to %s, inside %s' % (','.join(inr[:3]), spec), None
    ev = 'resolves to %s; range %s' % (','.join(vs[:3]), spec)
    if spec and all(x is False for x in inr):
        return UNSAT, ev + ' -> outside', None
    return UNK, ev + ' -> not comparable', None


def obs_grep(pr, hits):
    ch = pr.get('channel')
    scope = '%s; enumerated: %s' % (','.join(pr.get('exts') or ['all files']),
                                    (pr.get('enumerates') or '?')[:90])
    if ch == 'grep_absent':
        if hits:
            code = [h for h in hits if (h.get('at') or 'code') == 'code']
            guard_hits = {'text_hits': len(hits) - len(code), 'code_hits': len(code)}
            if not code:
                return UNK, ('%d hit(s) but none in code (all comment/string literals); '
                             'guard absence not established' % len(hits)), guard_hits
            h = code[0]
            return UNSAT, '%d code hit(s); first %s:%d %s' % (
                len(code), h['file'], h['line'], h['text'][:110]), guard_hits
        if not pr.get('closed_enumeration'):
            return UNK, '0 hits but enumeration is open', None
        return SAT, '0 hits over ' + scope, None
    if ch in ('grep_present', 'config_surface'):
        if hits:
            h = hits[0]
            return SAT, '%d hit(s); first %s:%d %s' % (len(hits), h['file'], h['line'], h['text'][:110]), None
        if pr.get('closed_enumeration'):
            return UNSAT, '0 hits over ' + scope, None
        return UNK, '0 hits, open search', None
    return UNK, 'unhandled channel %r' % ch, None


def obs_bytecode(pr, obs):
    cls = obs.get('jar_classes') or []
    if not cls:
        return UNK, 'no jar on hand (source-only snapshot)', None
    pat = pr.get('pattern') or ''
    try:
        rx = re.compile(pat)
    except re.error:
        return UNK, 'bad bytecode pattern', None
    hit = [c for c in cls if rx.search(c)]
    if hit:
        return SAT, 'class %s present in jar' % hit[0], None
    if pr.get('closed_enumeration'):
        return UNSAT, 'no class matches over %d classes' % len(cls), None
    return UNK, 'no class matches, open enumeration', None


def judge_one(eid, card, obs, dep=None, spec=None, fixed=None, osv=None):
    hits = obs.get('hits') or {}
    dep = dep or {}
    lines = []
    for cond in card['conditions']:
        pr = cond.get('gauge') or {}
        ch = pr.get('channel') or 'none'
        if cond.get('probe_problems'):
            st, ev, gh = UNK, 'probe rejected at extraction: ' + '; '.join(cond['probe_problems']), None
        elif ch == 'runtime_form':
            st, ev, gh = UNK, 'only decidable at run time (%s)' % (pr.get('enumerates') or 'runtime state')[:70], None
        elif ch == 'bytecode':
            st, ev, gh = obs_bytecode(pr, obs)
        elif ch == 'dep_version':
            st, ev, gh = obs_dep(dep.get(cond['id']), spec, fixed, osv)
        else:
            st, ev, gh = obs_grep(pr, hits.get(cond['id']) or [])
        rec = {'id': cond['id'], 'class': cond.get('class'),
               'decisive': bool(cond.get('decisive')), 'channel': ch,
               'status': st, 'evidence': ev,
               'text': cond.get('text'),
               'quote': cond.get('upstream_quote'),
               'agreement': cond.get('agreement')}
        if gh is not None:
            rec['guard_hits'] = gh
        lines.append(rec)
    dec = [x for x in lines if x['decisive']]
    unsat = [x for x in dec if x['status'] == UNSAT]
    unk = [x for x in dec if x['status'] == UNK]
    if unsat:
        verdict, driver = 'not_exploitable', unsat[0]['id']
    elif unk:
        verdict, driver = 'suspend', unk[0]['id']
    else:
        verdict, driver = 'exploitable', ''
    bucket = ''
    if verdict == 'suspend':
        chans = {x['channel'] for x in unk}
        bucket = 'suspend-tool' if chans == {'runtime_form'} else 'suspend-evidence'
    return {'task': eid, 'cve': card.get('cve'), 'verdict': verdict, 'driver': driver,
            'suspend_bucket': bucket, 'files_seen': obs.get('files_seen'),
            'isolation_violations': card.get('isolation_violations') or [],
            'conditions': lines,
            'audit_only': [x for x in lines if not x['decisive']]}


def main():
    os.makedirs(VERD, exist_ok=True)
    man = {m['id']: m for m in json.load(
        open(os.path.join(FC, 'manifest.json'), encoding='utf-8'))}
    rp = os.path.join(FC, 'resolved.json')
    resolved = json.load(open(rp, encoding='utf-8')) if os.path.exists(rp) else {}
    rngp = os.path.join(FC, 'osvrange.json')
    osvr = json.load(open(rngp, encoding='utf-8')) if os.path.exists(rngp) else {}
    only = sys.argv[1] if len(sys.argv) > 1 else '-'
    ids = sorted(f[:-10] for f in os.listdir(CARDS) if f.endswith('.card.json'))
    if only != '-':
        want = [w for w in only.split(',') if w]
        ids = [i for i in ids if any(w in i for w in want)]
    out = []
    for eid in ids:
        card = json.load(open(os.path.join(CARDS, eid + '.card.json'), encoding='utf-8'))
        op = os.path.join(OBS, eid + '.obs.json')
        obs = json.load(open(op, encoding='utf-8')) if os.path.exists(op) else {}
        dep = (resolved.get(eid) or {}).get('deps') or {}
        v = judge_one(eid, card, obs, dep,
                      (man.get(eid) or {}).get('affected'),
                      (man.get(eid) or {}).get('fixed'),
                      osvr.get(eid))
        v['label'] = None
        json.dump(v, open(os.path.join(VERD, eid + '.verdict.json'), 'w', encoding='utf-8'),
                  ensure_ascii=False, indent=1)
        out.append(v)
        print('%-52s %-16s driver=%-4s %s' % (eid, v['verdict'], v['driver'], v['suspend_bucket']), flush=True)
    return out


if __name__ == '__main__':
    main()