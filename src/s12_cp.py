
"""Resolve a real compile classpath for every java task in dyn_tasks.json.

The first version of the task builder guessed the jar closure by walking pom.xml
files inside the local repository.  That misses everything a parent pom or a BOM
manages, and the resulting classpath was often a single jar wide, so the generated
case could not even link the library.  Here maven itself resolves the closure for a
throw-away pom that declares exactly one dependency, which is what a downstream
project would get.
"""
import json, os, re, subprocess, sys, tempfile, shutil

ROOT = r'D:\4\src'
M2 = r'C:\Users\25114\.m2\repository'
WORK = os.path.join(ROOT, '_cpgen')
TASKS = os.path.join(ROOT, 'dyn_tasks.json')
OUT = os.path.join(ROOT, 'dyn_cp.json')
MAXJARS = 80
MVN = os.environ.get('MVN') or r'D:\b\toolchains\maven\bin\mvn.cmd'

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>local</groupId><artifactId>resolve</artifactId><version>1</version>
  <dependencies>
    <dependency>
      <groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version>
    </dependency>
  </dependencies>
</project>
"""

def resolve(coord, ver):
    g, a = coord.split(':', 1)
    d = os.path.join(WORK, re.sub(r'[^A-Za-z0-9_.-]', '_', coord + '_' + ver))
    if os.path.isdir(d):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'pom.xml'), 'w', encoding='utf-8') as f:
        f.write(POM % (g, a, ver))
    cpfile = os.path.join(d, 'cp.txt')
    cmd = [MVN, '-B', '-q', 'dependency:build-classpath',
           '-Dmdep.outputFile=' + cpfile, '-Dmdep.includeScope=test']
    for offline in (True, False):
        c = cmd[:3] + (['-o'] if offline else []) + cmd[3:]
        try:
            p = subprocess.run(c, cwd=d, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            continue
        if os.path.exists(cpfile) and os.path.getsize(cpfile) > 0:
            with open(cpfile, encoding='utf-8') as f:
                txt = f.read().strip()
            jars = [j for j in txt.split(';') if j.lower().endswith('.jar') and os.path.exists(j)]
            if jars:
                return jars + extra_apis(), ('offline' if offline else 'online'), ''
        if p.returncode == 0:
            break
    err = (p.stderr or p.stdout or '').strip()
    err = '\n'.join([ln for ln in err.splitlines() if 'ERROR' in ln][:3])[:400]
    return [], '', err

API_JARS = [
    os.path.join(M2, 'javax', 'servlet', 'javax.servlet-api', '3.1.0', 'javax.servlet-api-3.1.0.jar'),
    os.path.join(M2, 'jakarta', 'servlet', 'jakarta.servlet-api', '4.0.4', 'jakarta.servlet-api-4.0.4.jar'),
]

def extra_apis():
    """Container APIs a downstream project always has but a library never declares.

    commons-fileupload marks javax.servlet as provided, so maven's runtime
    resolution leaves it out and nothing that replays the project's real call
    site (ServletFileUpload.parseRequest(HttpServletRequest)) can even compile.
    These are the platform interfaces, not the library under test.
    """
    out = []
    for j in API_JARS:
        if os.path.exists(j) and j not in out:
            out.append(j)
    return out

def rel(p):
    ap = os.path.abspath(p)
    if ap.lower().startswith(M2.lower() + os.sep):
        return os.path.relpath(ap, M2)
    return ap

def main():
    os.makedirs(WORK, exist_ok=True)
    tasks = json.load(open(TASKS, encoding='utf-8'))
    only = [x for x in (os.environ.get('ONLY') or '').split(',') if x.strip()]
    log = {}
    todo = [t for t in tasks if t.get('lang') == 'java']
    if only:
        todo = [t for t in todo if t['eid'] in only]
    print('java tasks:', len(todo), flush=True)
    for i, t in enumerate(todo, 1):
        coord, ver = t['component'], t['version']
        if ':' not in coord or not ver:
            log[t['eid']] = {'status': 'skip', 'err': 'no coordinate or version'}
            print('%-2d SKIP %-46s' % (i, t['eid'][:46]), flush=True)
            continue
        jars, mode, err = resolve(coord, ver)
        if jars:
            trunc = jars[:MAXJARS]
            t['jars'] = [rel(j) for j in trunc]
            t['cp_n'] = len(jars)
            if len(jars) > MAXJARS:
                t['cp_note'] = 'classpath truncated to %d of %d jars' % (MAXJARS, len(jars))
            log[t['eid']] = {'status': 'ok', 'mode': mode, 'n_jars': len(jars), 'kept': len(trunc)}
            print('%-2d OK   %-46s %-6s %3d jars' % (i, t['eid'][:46], mode, len(jars)), flush=True)
        else:
            log[t['eid']] = {'status': 'fail', 'err': err}
            print('%-2d FAIL %-46s %s' % (i, t['eid'][:46], err[:90]), flush=True)
    json.dump(tasks, open(TASKS, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    json.dump(log, open(OUT, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    ok = sum(1 for v in log.values() if v['status'] == 'ok')
    print('resolved %d / %d' % (ok, len(log)), flush=True)

if __name__ == '__main__':
    main()