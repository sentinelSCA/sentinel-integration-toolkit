import email, hashlib, json, stat, sys, tarfile, zipfile
from pathlib import Path, PurePosixPath
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
run = Path(sys.argv[1])
stage = run/'stage'
files = set(json.loads((run/'build-inputs.json').read_text()))

def require(ok, message):
    if not ok:
        raise SystemExit('BLOCKED: ' + message)

def safe(path):
    p = PurePosixPath(path)
    return not p.is_absolute() and '..' not in p.parts and '\\' not in path

wheels = list((run/'dist').glob('*.whl'))
sdists = list((run/'dist').glob('*.tar.gz'))
require(len(wheels)==len(sdists)==1 and len(list((run/'dist').iterdir()))==2, 'Expected exactly one wheel and sdist')
wheel, sdist = wheels[0], sdists[0]
require(wheel.name.endswith('-py3-none-any.whl'), 'Unexpected wheel platform tag')
expected_wheel = {p.removeprefix('src/'):p for p in files if p.startswith('src/sentinel_toolkit/')}
with zipfile.ZipFile(wheel) as z:
    names = z.namelist()
    require(len(names)==len(set(names)) and all(safe(n) for n in names), 'Unsafe wheel paths')
    require(all(not stat.S_ISLNK(i.external_attr >> 16) for i in z.infolist()), 'Wheel symlink')
    payload = {n for n in names if not n.endswith('/') and '.dist-info/' not in n}
    require(payload == set(expected_wheel), 'Unexpected wheel payload: '+str(sorted(payload ^ set(expected_wheel))))
    for name, source in expected_wheel.items():
        require(z.read(name)==(stage/source).read_bytes(), 'Wheel source mismatch: '+name)
    metas = [n for n in names if n.endswith('.dist-info/METADATA')]
    require(len(metas)==1, 'Unexpected wheel metadata count')
    prefix = metas[0].rsplit('/',1)[0]+'/'
    allowed_meta = {prefix+n for n in ('METADATA','WHEEL','RECORD','top_level.txt')}
    legal = {'LICENSE','NOTICE','THIRD_PARTY_NOTICES.md'}
    allowed_meta |= {prefix+'licenses/'+n for n in legal}
    require(set(names)-payload <= allowed_meta, 'Unexpected metadata files')
    for name in legal:
        require(prefix+'licenses/'+name in names and z.read(prefix+'licenses/'+name)==(stage/name).read_bytes(), 'Wheel legal file mismatch: '+name)
    meta = email.message_from_bytes(z.read(metas[0]))
    require(canonicalize_name(meta['Name'])=='sentinel-integration-toolkit' and meta['Version']=='0.1.0', 'Wheel identity mismatch')
    require(meta.get_all('License-Expression')==['Apache-2.0'] and sorted(meta.get_all('License-File',[]))==sorted(legal), 'Incorrect license metadata')
    require(SpecifierSet(meta['Requires-Python']).contains('3.12.3'), 'Unexpected Python requirement')
    reqs = [Requirement(s) for s in meta.get_all('Requires-Dist', [])]
    require(len(reqs)==2 and all(not r.url for r in reqs), 'Unexpected dependencies')
    core = [r for r in reqs if r.marker is None]
    optional = [r for r in reqs if r.marker is not None]
    require(len(core)==1 and canonicalize_name(core[0].name)=='cryptography' and core[0].specifier==SpecifierSet('>=42,<52'), 'Unexpected core dependency')
    require(len(optional)==1 and canonicalize_name(optional[0].name)=='boxlite' and optional[0].specifier==SpecifierSet('==0.16.1') and optional[0].marker.evaluate({'extra':'boxlite'}) and not optional[0].marker.evaluate({'extra':''}), 'BoxLite must remain optional')
    require(meta.get_all('Provides-Extra',[])==['boxlite'], 'Unexpected extras')
print('WHEEL CONTENT: PASS')
print('CORE DEPENDENCY: cryptography>=42,<52')
print('OPTIONAL DEPENDENCY: boxlite==0.16.1')
with tarfile.open(sdist,'r:gz') as t:
    members = t.getmembers()
    require(all(safe(m.name) and (m.isfile() or m.isdir()) for m in members), 'Unsafe source archive members')
    require(len({m.name for m in members})==len(members), 'Duplicate source archive paths')
    roots={PurePosixPath(m.name).parts[0] for m in members}
    require(len(roots)==1, 'Unexpected archive roots')
    root=next(iter(roots))
    archive={m.name.removeprefix(root+'/'):m for m in members if m.isfile()}
    require(files <= archive.keys(), 'Source archive missing approved inputs: '+str(sorted(files-archive.keys())))
    for name in files:
        require(t.extractfile(archive[name]).read()==(stage/name).read_bytes(), 'Source archive mismatch: '+name)
    for name in ('PKG-INFO','src/sentinel_integration_toolkit.egg-info/PKG-INFO'):
        smeta=email.message_from_bytes(t.extractfile(archive[name]).read())
        require(smeta.get_all('License-Expression')==['Apache-2.0'] and sorted(smeta.get_all('License-File',[]))==sorted(legal), 'Incorrect sdist license metadata: '+name)
    generated = {'PKG-INFO','setup.cfg'} | {'src/sentinel_integration_toolkit.egg-info/'+n for n in ('PKG-INFO','SOURCES.txt','dependency_links.txt','requires.txt','top_level.txt')}
    require(set(archive)-files <= generated, 'Unexpected source archive files: '+str(sorted(set(archive)-files-generated)))
print('SOURCE DISTRIBUTION CONTENT: PASS')
print('PRIVATE QUALIFICATION DATA INCLUDED: 0')
print('PRODUCTION CREDENTIAL FILES INCLUDED: 0 (path allowlist)')
print('DISTRIBUTION METADATA: PASS')
print('APACHE-2.0 LICENSE AND NOTICES: PASS')
(run/'archive-inventory.json').write_text(json.dumps({'wheel':wheel.name,'wheel_members':sorted(names),'sdist':sdist.name,'sdist_files':sorted(archive)},indent=2)+'\n')
