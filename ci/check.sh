#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BASE="${PYTHON_BIN:-$(command -v python3)}"
RUN="${1:?Supply absolute unused workspace outside checkout}"
[[ "$BASE" = /* && -x "$BASE" && "$RUN" = /* && ! -e "$RUN" && ! -L "$RUN" ]]
[[ $# -le 2 ]]
"$BASE" -I -B - "$ROOT" "$RUN" <<'PYCODE'
import sys,platform
from pathlib import Path
root,run=map(Path,sys.argv[1:])
if sys.version_info[:2]!=(3,12) or sys.platform!='linux' or platform.machine()!='x86_64' or run.resolve().is_relative_to(root): raise SystemExit('BLOCKED: invalid platform/workspace')
PYCODE
mkdir -m 700 "$RUN"
mkdir -m 700 "$RUN"/{home,tmp,cache,stage,dist,work,wheelhouse}
clean() { env -i HOME="$RUN/home" PATH=/usr/local/bin:/usr/bin:/bin TMPDIR="$RUN/tmp" XDG_CACHE_HOME="$RUN/cache" PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 "$@"; }
clean "$BASE" -I -B "$ROOT/ci/acquire_locked.py" "$ROOT" "$RUN" "${@:2}" | tee "$RUN/wheel-acquisition.log"
(cd "$RUN"; sha256sum -c "$ROOT/ci/wheelhouse.sha256")
clean "$BASE" -I -B - "$ROOT" "$RUN" <<'PYCODE'
import hashlib,json,shutil,sys
from pathlib import Path
root,run=map(Path,sys.argv[1:]); files={'MANIFEST.in','README.md','pyproject.toml','LICENSE','NOTICE','THIRD_PARTY_NOTICES.md','docs/BOXLITE_QUICKSTART.md','docs/DEVELOPER_GUIDE.md','docs/QUALIFICATION.md','docs/SECURITY_MODEL.md','docs/TRUST_BOUNDARY.md','examples/local_authority_demo.py','examples/boxlite_health_demo.py'}
files.update(p.relative_to(root).as_posix() for p in (root/'src/sentinel_toolkit').rglob('*.py'))
files.update(p.relative_to(root).as_posix() for p in (root/'tests/unit').glob('test_*.py'))
manifest=[]
for rel in sorted(files):
    src=root/rel
    if not src.is_file() or src.resolve()!=src: raise SystemExit('BLOCKED: invalid build input '+rel)
    raw=src.read_bytes(); manifest.append(hashlib.sha256(raw).hexdigest()+'  '+rel+'\n')
    for folder in ['stage']+(['work'] if rel.startswith(('tests/unit/','examples/')) else []):
        p=run/folder/rel; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(raw)
(run/'build-inputs.sha256').write_text(''.join(manifest)); (run/'build-inputs.json').write_text(json.dumps(sorted(files)))
shutil.copyfile(root/'ci/run_regression.py',run/'work/run_regression.py')
PYCODE
PIP_WHEEL="$RUN/wheelhouse/pip-26.3-py3-none-any.whl"
new_env() {
    local label="$1" group="$2" vp="$RUN/$1-venv/bin/python"
    (cd "$RUN"; sha256sum -c "$ROOT/ci/wheelhouse.sha256")
    clean "$BASE" -I -m venv --without-pip "$RUN/$label-venv"
    clean env PYTHONPATH="$PIP_WHEEL" "$vp" -B -s -m pip install --ignore-installed --no-deps --no-input --no-index --find-links "$RUN/wheelhouse" --only-binary=:all: --require-hashes -r "$ROOT/ci/locks/bootstrap.txt"
    clean "$vp" -I -B -m pip install --no-input --no-index --find-links "$RUN/wheelhouse" --only-binary=:all: --require-hashes -r "$ROOT/ci/locks/$group.txt"
    clean "$vp" -I -B "$ROOT/ci/verify_locked_env.py" "$ROOT" "$group" bare
}
new_env build build 2>&1 | tee "$RUN/build-dependencies.log"
BPY="$RUN/build-venv/bin/python"
clean "$BPY" -I -B -m pip freeze --all > "$RUN/build-tools.txt"
clean "$BPY" -I -B -m build --no-isolation --outdir "$RUN/dist" "$RUN/stage" 2>&1 | tee "$RUN/build.log"
clean "$BPY" -I -B "$ROOT/ci/archive_review.py" "$RUN" | tee "$RUN/archive-review.log"
WHEEL="$RUN/dist/sentinel_integration_toolkit-0.1.0-py3-none-any.whl"
SDIST="$RUN/dist/sentinel_integration_toolkit-0.1.0.tar.gz"
(cd "$RUN"; sha256sum dist/* > distribution.sha256)
cd "$RUN/work"
for label in wheel-core sdist-core wheel-boxlite; do
    mode=core; archive="$WHEEL"
    if [[ "$label" == wheel-boxlite ]]; then mode=boxlite; fi
    if [[ "$label" == sdist-core ]]; then archive="$SDIST"; fi
    new_env "$label" "$mode" 2>&1 | tee "$RUN/$label-dependencies.log"
    VP="$RUN/$label-venv/bin/python"
    if [[ "$label" == sdist-core ]]; then
        clean "$VP" -I -B -m pip install --no-input --no-index --find-links "$RUN/wheelhouse" --only-binary=:all: --require-hashes -r "$ROOT/ci/locks/build.txt" | tee "$RUN/$label-build-tools.log"
    fi
    digest="$(sha256sum "$archive" | cut -d' ' -f1)"
    # The archive is locally built and independently checked above; install without dependency resolution.
    printf '%s --hash=sha256:%s\n' "$archive" "$digest" > "$RUN/$label-artifact.txt"
    clean "$VP" -I -B -m pip install --no-input --no-index --no-deps --no-build-isolation --require-hashes -r "$RUN/$label-artifact.txt" 2>&1 | tee "$RUN/$label-install.log"
    if [[ "$label" == sdist-core ]]; then
        clean "$VP" -I -B -m pip uninstall -y build packaging pyproject-hooks setuptools wheel | tee "$RUN/$label-remove-build-tools.log"
    fi
    clean "$VP" -I -B "$ROOT/ci/verify_locked_env.py" "$ROOT" "$mode" installed | tee "$RUN/$label-inventory.log"
    clean "$VP" -I -B -m pip check | tee "$RUN/$label-pip-check.log"
    clean "$VP" -I -B "$ROOT/ci/verify_install.py" "$RUN/build-inputs.sha256" "$archive" "$mode" "$ROOT" | tee "$RUN/$label-provenance.log"
    clean "$VP" -B -u examples/local_authority_demo.py 2>&1 | tee "$RUN/$label-offline.log"
    grep -Fxq 'OFFLINE DEVELOPER EXAMPLE: 4/4 PASS' "$RUN/$label-offline.log"
    clean "$VP" -B -u run_regression.py 2>&1 | tee "$RUN/$label-regression.log"
    grep -Fxq 'INSTALLED REGRESSION: 191/191 PASS' "$RUN/$label-regression.log"
    echo "LOCKED CI INSTALLATION $label: PASS"
done
(cd "$RUN/stage"; sha256sum -c "$RUN/build-inputs.sha256")
(cd "$RUN"; sha256sum -c distribution.sha256; sha256sum -c "$ROOT/ci/wheelhouse.sha256")
echo 'LOCKED CI INSTALLATION MODES: 3/3 PASS'
echo 'INSTALLED REGRESSION: 573/573 EXECUTIONS PASS (191 UNIQUE TESTS)'
echo 'ACTUAL MICROVM EXECUTION: NOT RUN BY CI'
echo 'LOCKED CI RUNNER: PASS'
