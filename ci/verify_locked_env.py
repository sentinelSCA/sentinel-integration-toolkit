import importlib.metadata as md,json,re,sys
from pathlib import Path
root=Path(sys.argv[1]); mode=sys.argv[2]; installed=sys.argv[3]=='installed'
expected=json.loads((root/'ci/groups.json').read_text())[mode]
if installed: expected['sentinel-integration-toolkit']='0.1.0'
actual={}
for d in md.distributions():
    n=re.sub(r'[-_.]+','-',d.metadata['Name']).lower()
    if n in actual or not Path(d.locate_file('')).resolve().is_relative_to(Path(sys.prefix).resolve()): raise SystemExit('BLOCKED: dependency provenance')
    actual[n]=d.version
if sys.prefix==sys.base_prefix or actual!=expected: raise SystemExit('BLOCKED: dependency inventory '+str(actual))
print('LOCKED ENVIRONMENT:',mode,'PASS',json.dumps(actual,sort_keys=True))
