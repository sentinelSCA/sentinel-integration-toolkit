import hashlib, importlib.metadata as md, importlib.util, json, sys
from pathlib import Path
from urllib.parse import unquote, urlparse
import sentinel_toolkit

manifest, archive, mode, root = map(str, sys.argv[1:])
archive, root = Path(archive).resolve(), Path(root).resolve()

def require(ok, why):
    if not ok: raise SystemExit('BLOCKED: '+why)

require(sys.prefix != sys.base_prefix, 'Not a virtual environment')
package = Path(sentinel_toolkit.__file__).resolve().parent
require(package.is_relative_to(Path(sys.prefix).resolve()), 'Package is outside new environment')
require(not package.is_relative_to(root), 'Source checkout imported')
require(not any(p and Path(p).resolve().is_relative_to(root) for p in sys.path), 'Checkout on sys.path')
require(md.version('sentinel-integration-toolkit')=='0.1.0', 'Incorrect installed version')
require(sentinel_toolkit.__version__=='0.1.0', 'Incorrect runtime version')
distribution = md.distribution('sentinel-integration-toolkit')
legal={'LICENSE','NOTICE','THIRD_PARTY_NOTICES.md'}
require(distribution.metadata.get_all('License-Expression')==['Apache-2.0'] and sorted(distribution.metadata.get_all('License-File',[]))==sorted(legal),'Installed license metadata mismatch')
for name in legal:
    members=[p for p in distribution.files or [] if str(p).endswith('.dist-info/licenses/'+name)]
    require(len(members)==1 and Path(distribution.locate_file(members[0])).read_bytes()==(root/name).read_bytes(),'Installed legal file mismatch: '+name)
print('INSTALLED LICENSE AND NOTICES: PASS')
origin = json.loads(distribution.read_text('direct_url.json') or '{}')
url = urlparse(origin.get('url',''))
require(url.scheme=='file' and Path(unquote(url.path)).resolve()==archive, 'Installation did not originate from approved local archive')
require(not origin.get('dir_info',{}).get('editable'), 'Editable install not allowed')
expected = {}
for line in Path(manifest).read_text().splitlines():
    digest, path = line.split('  ',1)
    if path.startswith('src/sentinel_toolkit/'):
        expected[path.removeprefix('src/sentinel_toolkit/')] = digest
actual = {p.relative_to(package).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in package.rglob('*.py')}
require(actual==expected, 'Installed module bytes differ from approved inputs')
# Core imports must succeed without BoxLite, including lazy adapter imports.
from sentinel_toolkit.client.transport import AuthorizationClient
from sentinel_toolkit.verification.verifier import verify_response
from sentinel_toolkit.enforcement.guard import ExecutorGuard
from sentinel_toolkit.enforcement.sqlite_store import SQLiteReplayStore
from sentinel_toolkit.adapters.boxlite.supervisor import SupervisedBoxLiteHealthAdapter
if mode=='core':
    require(importlib.util.find_spec('boxlite') is None, 'Unexpected BoxLite installation')
    try: md.version('boxlite')
    except md.PackageNotFoundError: pass
    else: raise SystemExit('BLOCKED: BoxLite dependency present in core environment')
else:
    require(mode=='boxlite' and md.version('boxlite')=='0.16.1', 'Incorrect optional runtime version')
    import boxlite
print('INSTALLED PACKAGE ORIGIN: APPROVED LOCAL ARCHIVE')
print('INSTALLED MODULE FINGERPRINTS: PASS',len(expected))
print('CORE IMPORTS: PASS')
print('BOXLITE OPTIONAL DEPENDENCY:', 'ABSENT AS REQUIRED' if mode=='core' else '0.16.1 PRESENT')
print('CRYPTOGRAPHY VERSION:',md.version('cryptography'))
