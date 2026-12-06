import hashlib,json,platform,re,shutil,ssl,sys
from pathlib import Path
from urllib import parse,request
root,run=map(Path,sys.argv[1:3]); local=Path(sys.argv[3]).resolve() if len(sys.argv)==4 else None
if sys.version_info[:2]!=(3,12) or sys.platform!='linux' or platform.machine()!='x86_64': raise SystemExit('BLOCKED: CPython 3.12 Linux x86_64 required')
records=json.loads((root/'ci/wheel-inventory.json').read_text()); groups=json.loads((root/'ci/groups.json').read_text())
if len(records)!=10 or set(groups)!={'bootstrap','build','core','boxlite'}: raise SystemExit('BLOCKED: dependency inventory')
for group,versions in groups.items():
    lines=(root/'ci/locks'/f'{group}.txt').read_text().splitlines()
    actual={x for x in lines if x and not x.startswith('#')}
    expected={f'{n}=={v} --hash=sha256:{records[n]["sha256"]}' for n,v in versions.items() if records[n]['version']==v}
    if actual!=expected or len(expected)!=len(versions): raise SystemExit('BLOCKED: inconsistent lock')
manifest={f'wheelhouse/{x["filename"]}':x['sha256'] for x in records.values()}
if manifest!={n:h for h,n in (l.split('  ',1) for l in (root/'ci/wheelhouse.sha256').read_text().splitlines())}: raise SystemExit('BLOCKED: wheel manifest mismatch')
class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=request.build_opener(request.ProxyHandler({}),NoRedirect(),request.HTTPSHandler(context=ssl.create_default_context()))
for n,x in sorted(records.items()):
    f=x['filename']; size=x['bytes']; digest=x['sha256']; u=parse.urlsplit(x['url'])
    if Path(f).name!=f or not f.endswith('.whl') or not re.fullmatch('[0-9a-f]{64}',digest) or type(size) is not int or not 0<size<=128*1024*1024 or u.scheme!='https' or u.netloc!='files.pythonhosted.org' or u.query or u.fragment or u.path.rsplit('/',1)[-1]!=f: raise SystemExit('BLOCKED: invalid wheel inventory')
    h=hashlib.sha256(); total=0
    if local is not None:
        source=local/f
        if not source.is_file() or source.is_symlink(): raise SystemExit('BLOCKED: missing local wheel')
        inp=source.open('rb')
    else: inp=opener.open(x['url'],timeout=60)
    with inp, (run/'wheelhouse'/f).open('xb') as out:
        if local is None and inp.status!=200: raise SystemExit('BLOCKED: download response')
        while chunk:=inp.read(1024*1024):
            total+=len(chunk)
            if total>size: raise SystemExit('BLOCKED: wheel size')
            h.update(chunk); out.write(chunk)
    if total!=size or h.hexdigest()!=digest: raise SystemExit('BLOCKED: wheel digest '+n)
    print('LOCKED WHEEL VERIFIED:',n,x['version'])
print('LOCKED WHEELHOUSE: 10/10 PASS')
