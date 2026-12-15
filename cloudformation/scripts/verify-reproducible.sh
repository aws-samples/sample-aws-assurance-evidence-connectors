#!/usr/bin/env bash
#
# Proves the claim that scripts/build.sh is byte-for-byte reproducible.
#
# Reproducibility can break on either of two axes:
#
#   The source path: direct_url.json records the absolute path of the source
#   tree (PEP 610), and its hash lands in RECORD.
#
#   The umask: the zip format stores Unix permission bits per entry, and pip
#   and cp take them from the host.
#
# So this varies both at once: two source paths and two umasks. A build that
# passes here can be rebuilt on another machine without CloudFormation redeploying
# identical code, and you can compare a prebuilt zip against your own.
#
# Usage: ./scripts/verify-reproducible.sh [path-to-the-python-library]

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SRC=${1:-$REPO_ROOT/../library}

[ -f "$SRC/pyproject.toml" ] || {
  echo "verify-reproducible.sh: no pyproject.toml under $SRC" >&2
  exit 1
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# A second copy of the same source at a different absolute path.
cp -R "$SRC" "$WORK/library-at-another-path"

echo "==> build A: original path, umask 022"
( umask 022; OUT="$WORK/a.zip" "$REPO_ROOT/scripts/build.sh" "$SRC" >/dev/null )

echo "==> build B: different path, different umask"
( umask 002; OUT="$WORK/b.zip" "$REPO_ROOT/scripts/build.sh" "$WORK/library-at-another-path" >/dev/null )

# Hashed with python3 rather than sha256sum or shasum. sha256sum is GNU
# coreutils and absent on macOS; shasum ships with perl and is absent on a
# minimal Amazon Linux 2023. build.sh already requires python3 to run pip, so
# this adds no dependency.
sha256() { "${PYTHON:-python3}" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

a=$(sha256 "$WORK/a.zip")
b=$(sha256 "$WORK/b.zip")

echo "  A $a"
echo "  B $b"

if [ "$a" = "$b" ]; then
  echo "==> reproducible"
  exit 0
fi

echo "==> NOT reproducible - the differing entries are:" >&2
"${PYTHON:-python3}" - "$WORK/a.zip" "$WORK/b.zip" >&2 <<'PY'
import hashlib, sys, zipfile
a, b = (zipfile.ZipFile(p) for p in sys.argv[1:3])
ia = {i.filename: i for i in a.infolist()}
ib = {i.filename: i for i in b.infolist()}
for name in sorted(set(ia) | set(ib)):
    if name not in ia or name not in ib:
        print(f"  only in one archive: {name}")
        continue
    if hashlib.sha256(a.read(name)).hexdigest() != hashlib.sha256(b.read(name)).hexdigest():
        print(f"  content differs: {name}")
    if ia[name].external_attr != ib[name].external_attr:
        print(f"  mode differs: {name} "
              f"{ia[name].external_attr >> 16:o} vs {ib[name].external_attr >> 16:o}")
    if ia[name].date_time != ib[name].date_time:
        print(f"  timestamp differs: {name}")
PY
exit 1
