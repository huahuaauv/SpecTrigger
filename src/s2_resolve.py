#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# S2 dependency-version resolver.
# Reads the build files captured by s2_scan.py and answers one question:
# what version of <artifact> does this snapshot actually resolve to?
# It never reads the dataset's own pinned_version field; that stays in eval/.
import json, os, re, sys
from s2_scan import vcmp, in_range

DEP_BLOCK = re.compile(r'<dependency>(.*?)</dependency>', re.S)
GRADLE_COORD = re.compile(r'([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([^\s\'"]+))?')


def pom_props(text):
    props = {}
    m = re.search(r'<properties>(.*?)</properties>', text, re.S)
    if m:
        for k, v in re.findall(r'<([A-Za-z0-9_.\-]+)>([^<]*)</\1>', m.group(1)):
            props[k.strip()] = v.strip()
    return props


def deref(val, props, depth=0):
    if depth > 4 or not val:
        return val
    m = re.search(r'\$\{([^}]+)\}', val)
    if not m:
        return val
    rep = props.get(m.group(1).strip())
    if rep is None:
        return None
    return deref(val[:m.start()] + rep + val[m.end():], props, depth + 1)


def names_of(artifact):
    a = (artifact or '').strip()
    if not a:
        return []
    out = [a]
    if ':' in a:
        g, a2 = a.split(':', 1)
        out = [a2.strip(), a.strip(), g.strip() + ':' + a2.strip()]
    return [x for x in out if x]


def from_pom(text, names):
    props = pom_props(text)
    found = []
    for blk in DEP_BLOCK.findall(text):
        a = re.search(r'<artifactId>([^<]+)</artifactId>', blk)
        if not a or a.group(1).strip() not in names:
            continue
        v = re.search(r'<version>([^<]+)</version>', blk)
        if not v:
            continue
        raw = v.group(1).strip()
        val = deref(raw, props)
        found.append((val, 'dependency ' + a.group(1).strip()))
    for mg in re.findall(r'<dependencyManagement>(.*?)</dependencyManagement>', text, re.S):
        for blk in DEP_BLOCK.findall(mg):
            a = re.search(r'<artifactId>([^<]+)</artifactId>', blk)
            if not a or a.group(1).strip() not in names:
                continue
            v = re.search(r'<version>([^<]+)</version>', blk)
            if not v:
                continue
            found.append((deref(v.group(1).strip(), props), 'managed ' + a.group(1).strip()))
    for k, v in props.items():
        if 'version' in k.lower() and any(n.lower() in k.lower() for n in names):
            found.append((v, 'property ' + k))
    return found


def from_gradle(text, names):
    out = []
    for m in GRADLE_COORD.finditer(text):
        if m.group(2) not in names:
            continue
        ver = m.group(3) or ''
        if ver.startswith('$'):
            key = re.escape(ver.strip('${}'))
            vm = re.search(key + r'\s*=\s*[\'\"]([^\'\"]+)', text)
            ver = vm.group(1) if vm else ''
        out.append((ver, 'gradle ' + m.group(0)[:50]))
    return out


VERTOK = re.compile(r'([0-9][0-9A-Za-z_.\-]*)')
OPS = re.compile(r'^\s*(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|>|<|=|:)\s*')
# A lower bound is not a pin: "starlette>=0.37.2,<0.41.0" resolves to the newest version
# inside the range, which is not the number written on the line.
RANGEPIN = re.compile(r'^\s*(?:>=|>|~=|\^)\s*[0-9]')


def from_python(text, names, fname):
    out = []
    for n in names:
        nl = n.lower()
        for line in text.splitlines():
            low = line.lower()
            i = low.find(nl)
            while i >= 0:
                prev = low[i - 1] if i else ' '
                if prev.isalnum() or prev in '._-':
                    i = low.find(nl, i + 1)
                    continue
                after = line[i + len(n):]
                if RANGEPIN.match(after):
                    # range lower bound: unpinned, the resolver keeps no version
                    i = low.find(nl, i + 1)
                    continue
                body = OPS.sub('', after, count=1)
                if body != after or body.strip()[:1].isdigit():
                    m = VERTOK.match(body.strip())
                    if m:
                        out.append((m.group(1), fname + ' line'))
                i = low.find(nl, i + 1)
    return out


def clean(v):
    v = (v or '').strip().strip('\'\"')
    v = re.sub(r'\$\{[^}]*\}', '', v)
    v = re.sub(r'^(==|>=|<=|~=|>|<|=)', '', v).strip()
    return v if re.match(r'^[0-9]', v) else ''


BUILD_NAMES = ('pom.xml', 'build.gradle', 'build.gradle.kts', 'settings.gradle',
               'gradle.properties', 'requirements.txt', 'pyproject.toml', 'setup.py',
               'setup.cfg', 'environment.yml', 'Pipfile')
SKIP = {'.git', 'node_modules', '.gradle', '.idea', 'target', 'build', 'dist', 'docs',
        'site', '.mvn', '.github'}


def walk_build_files(root, cap=600):
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d.lower() not in SKIP]
        for fn in fns:
            low = fn.lower()
            if low in BUILD_NAMES or (low.startswith('requirements') and low.endswith('.txt')):
                out.append(os.path.relpath(os.path.join(dp, fn), root).replace('\\', '/'))
                if len(out) >= cap:
                    return out
    return out


def read_build_files(root, rels):
    out = {}
    for rel in list(rels) + [r for r in walk_build_files(root) if r not in rels]:
        p = os.path.join(root, rel.replace('/', os.sep))
        try:
            if os.path.getsize(p) > 400000:
                continue
            out[rel] = open(p, encoding='utf-8', errors='ignore').read()
        except OSError:
            pass
    return out


def resolve(build, artifact):
    names = names_of(artifact)
    cands = []
    for path, text in build.items():
        low = path.lower()
        if low.endswith('pom.xml'):
            got = from_pom(text, names)
        elif low.endswith(('.gradle', '.gradle.kts')):
            got = from_gradle(text, names)
        elif low.endswith(('.txt', '.toml', '.cfg', '.json', '.yml', '.yaml')):
            got = from_python(text, names, low)
        else:
            got = []
        for v, why in got:
            cv = clean(v)
            if cv:
                cands.append({'version': cv, 'from': path, 'how': why[:70]})
    if not cands:
        return {'versions': [], 'candidates': [],
                'why': 'artifact %r not declared in any build file' % (artifact,)}
    vers = sorted({c['version'] for c in cands}, key=lambda v: vcmp(v, '0'))
    return {'versions': vers, 'candidates': cands[:10],
            'why': '%d distinct version(s): %s' % (len(vers), ','.join(vers[:4]))}


def main():
    FC = r'D:\4\src'
    man = {m['id']: m for m in json.load(open(os.path.join(FC, 'manifest.json'), encoding='utf-8'))}
    obs_dir = os.path.join(FC, 'obs')
    out = {}
    for fn in sorted(os.listdir(obs_dir)):
        if not fn.endswith('.obs.json'):
            continue
        eid = fn[:-9]
        obs = json.load(open(os.path.join(obs_dir, fn), encoding='utf-8'))
        card = json.load(open(os.path.join(FC, 'cards', eid + '.card.json'), encoding='utf-8'))
        build = read_build_files(obs['snapshot'], obs.get('build_files') or [])
        res = {}
        for c in card['conditions']:
            g = c.get('gauge') or {}
            if g.get('channel') != 'dep_version':
                continue
            res[c['id']] = resolve(build, g.get('artifact'))
            res[c['id']]['artifact'] = g.get('artifact')
        out[eid] = {'artifact_manifest': man[eid]['component'], 'deps': res,
                    'n_build_files': len(build)}
    json.dump(out, open(os.path.join(FC, 'resolved.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)
    for k, v in out.items():
        for cid, d in v['deps'].items():
            print('%s %s %s -> %s' % (k[:40], cid, d['artifact'], d['why'][:90]))


if __name__ == '__main__':
    main()