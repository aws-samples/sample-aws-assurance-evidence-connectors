#!/usr/bin/env bash
#
# Builds the Lambda deployment zip.
#
# Two things make this more than `pip install -t`:
#
#   The wheels must match Lambda's platform, not this machine's. cryptography
#   and cffi ship compiled libraries, so a plain local install produces a zip
#   that works on this machine and fails inside Lambda.
#
#   boto3 and botocore are left out. The python3.12 runtime provides them, and
#   bundling them would triple the zip. The bundled Assurance service model,
#   not a newer boto3, is what makes the client work.
#
# The zip is byte-for-byte reproducible: the same library source,
# requirements.lock and font files produce the same hash, and no redeployment
# happens when nothing changed. requirements.lock pins every dependency,
# direct and transitive, by version and sha256.
#
# Usage: ./scripts/build.sh [path-to-the-library]
#   FIXTURES=<dir>   bundle a fixtures/ directory for the localdrive connector
#   FONT_DIR=<dir>   directory holding the DejaVu TTFs; found automatically if unset
#   PYTHON=<exe>     interpreter running pip (default python3)
#   ATTRIBUTION=write  regenerate THIRD-PARTY-LICENSES.txt from this build
#                      instead of failing when it is out of date (make attribution)

set -euo pipefail

# Resolve default paths against the repository, not the current directory, so
# the script works the same from the repo root and from scripts/.
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

SRC=${1:-$REPO_ROOT/../library}
PYTHON=${PYTHON:-python3}
OUT=${OUT:-$REPO_ROOT/build/assurance-evidence-import.zip}

# Every dependency, pinned by version and hash. Regenerate with `make lock`
# after editing requirements.in.
LOCK=$REPO_ROOT/requirements.lock
NOTICES=$REPO_ROOT/THIRD-PARTY-LICENSES.txt

# Lambda's python3.12 x86_64 runtime.
PLATFORM_ARGS=(
  --platform manylinux2014_x86_64
  --python-version 3.12
  --implementation cp
  --only-binary=:all:
  # A --target install cannot touch the interpreter's own packages, but pip
  # still warns about conflicts with them. That is noise about this machine,
  # printed on a build that is doing nothing wrong.
  --no-warn-conflicts
)

# The four font faces atlassian.py registers. A missing one does not crash the
# run — it makes every HTML document skip with PdfRenderError.
FONTS=(
  DejaVuSans.ttf
  DejaVuSans-Bold.ttf
  DejaVuSans-Oblique.ttf
  DejaVuSans-BoldOblique.ttf
)

# Each OS puts DejaVu somewhere different, and this script has to run on
# whatever machine you have.
FONT_SEARCH_ROOTS=(
  /usr/share/fonts          # Amazon Linux, RHEL, Fedora, Debian, Ubuntu
  /usr/local/share/fonts    # Linux, local install
  /opt/homebrew/share/fonts # macOS, Apple silicon Homebrew
  /Library/Fonts
  "$HOME/Library/Fonts"
)

die() { echo "build.sh: $*" >&2; exit 1; }

find_font_dir() {
  local root
  for root in "${FONT_SEARCH_ROOTS[@]}"; do
    [ -d "$root" ] || continue
    local hit
    hit=$(find "$root" -name DejaVuSans.ttf -print -quit 2>/dev/null) || true
    [ -n "$hit" ] && { dirname "$hit"; return 0; }
  done
  return 1
}

no_fonts() {
  cat >&2 <<'EOF'
build.sh: DejaVu Sans not found.

The PDF library's built-in fonts only cover latin-1. An em-dash — which the
Jira renderer emits for an empty field — crashes them. So the four DejaVu font
faces are bundled into the zip. Install them:

  Amazon Linux 2, RHEL      sudo yum install dejavu-sans-fonts
  Amazon Linux 2023, Fedora sudo dnf install dejavu-sans-fonts
  Debian, Ubuntu            sudo apt-get install fonts-dejavu-core
  macOS                     brew install --cask font-dejavu

Or point at a directory holding all four: FONT_DIR=/path/to/fonts ./scripts/build.sh
EOF
  exit 1
}


[ -f "$SRC/pyproject.toml" ] || die "no pyproject.toml under $SRC — pass the path to the library source"
# Absolute, so pip reads it as a directory: given a bare relative name such as
# library, pip looks for a package of that name on
# the index instead.
SRC=$(cd "$SRC" && pwd)
[ -f "$LOCK" ] || die "$LOCK is missing — run make lock"

FONT_DIR=${FONT_DIR:-$(find_font_dir || true)}
[ -n "$FONT_DIR" ] || no_fonts
for f in "${FONTS[@]}"; do
  [ -f "$FONT_DIR/$f" ] || die "$FONT_DIR/$f is missing — on Debian and Ubuntu all four faces are in fonts-dejavu-core"
done

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

echo "==> dependencies (Lambda platform wheels)"
"$PYTHON" -m pip install --quiet --target "$STAGE" "${PLATFORM_ARGS[@]}" \
  --no-deps --require-hashes -r "$LOCK"

# --no-deps, and a separate step: pip refuses to build a local source tree
# under --only-binary=:all:, and the package itself is pure Python so it does
# not need platform-specific wheels.
echo "==> assurance"
"$PYTHON" -m pip install --quiet --target "$STAGE" --no-deps "$SRC"

echo "==> fonts"
mkdir -p "$STAGE/fonts"
for f in "${FONTS[@]}"; do cp "$FONT_DIR/$f" "$STAGE/fonts/"; done
# The DejaVu license requires its notice to travel with the fonts. The copy in
# this package is always used, so the notice is there on every host and the
# zip does not depend on whether the host installed one.
cp "$REPO_ROOT/scripts/dejavu-fonts-LICENSE" "$STAGE/fonts/LICENSE"

if [ -n "${FIXTURES:-}" ]; then
  [ -d "$FIXTURES" ] || die "FIXTURES=$FIXTURES is not a directory"
  echo "==> fixtures"
  mkdir -p "$STAGE/fixtures"
  cp -R "$FIXTURES/." "$STAGE/fixtures/"
fi

echo "==> prune"
# Remove fontTools console scripts, man pages and bytecode: dead weight in a
# Lambda. dist-info stays, because connectors/__init__.py finds out-of-tree
# connectors through entry points.
rm -rf "$STAGE/bin" "$STAGE/share"
# Except direct_url.json. A local install records the absolute path of $SRC in
# it (PEP 610), so two checkouts at different paths would produce different
# bytes and CloudFormation would redeploy identical code. Nothing reads it at run
# time, and entry-point resolution does not need it.
#
# Its line in RECORD has to go with it. pip writes RECORD before this prune
# runs, so the hash of the deleted file stays behind and carries the same path
# dependence into a file that does survive.
#
# grep to a temporary file rather than `sed -i`: the -i flag takes a mandatory
# backup suffix on BSD sed and no argument on GNU sed, so either spelling breaks
# on the other platform, and this script supports macOS as a build host. perl -ni
# would work on macOS but is not guaranteed on a minimal Amazon Linux 2023.
find "$STAGE" -path '*.dist-info/direct_url.json' -delete
# pdfme's wheel installs its own test suite as a top-level "tests" package.
# It is not used at run time and would shadow any other "tests" on the path.
rm -rf "$STAGE/tests"
find "$STAGE" -path '*.dist-info/RECORD' -print | while IFS= read -r record; do
  # `|| true` because grep exits 1 when it filters everything out, which would
  # trip errexit on a RECORD that somehow held only that line.
  grep -v 'direct_url\.json' "$record" > "$record.pruned" || true
  mv "$record.pruned" "$record"
done
find "$STAGE" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$STAGE" -name '*.pyc' -delete

[ -f "$STAGE/assurance/aws_models/assurance/2022-07-26/service-2.json" ] \
  || die "the bundled Assurance model is missing from the zip — AWS_DATA_PATH would point at nothing and every call would raise UnknownServiceError"

echo "==> attribution"
# The zip bundles open-source packages, and their licenses require attribution.
# THIRD-PARTY-LICENSES.txt is generated from this staging directory -- what
# ships, not what requirements.in intends -- and the build fails if the
# committed copy has drifted from it.
if [ "${ATTRIBUTION:-}" = write ]; then
  "$PYTHON" "$REPO_ROOT/scripts/attribution.py" "$STAGE" --write "$NOTICES"
else
  "$PYTHON" "$REPO_ROOT/scripts/attribution.py" "$STAGE" --check "$NOTICES" \
    || die "THIRD-PARTY-LICENSES.txt does not match this build — run make attribution and commit it"
fi
cp "$NOTICES" "$STAGE/THIRD-PARTY-LICENSES.txt"

echo "==> zip"
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
OUT_ABS=$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")
# Normalize permissions before zipping. The zip format stores each entry's Unix
# mode in its external attributes, and those modes come from the build host: pip
# --target applies the caller's umask, and cp preserves whatever the font and
# fixture sources had. Without this, the same inputs on two hosts produce
# different bytes and CloudFormation redeploys identical code.
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +

# Fix the file times and sort the file list. The zip format stores both, so
# without this every build produces different bytes and CloudFormation redeploys
# code that did not change.
find "$STAGE" -exec touch -h -t 202601010000 {} +
# Written with Python's zipfile rather than the zip command, which many build
# hosts do not have. Entries are in byte order with the fixed time and the
# normalized modes, so the bytes depend only on the inputs.
"$PYTHON" - "$STAGE" "$OUT_ABS" <<'PY'
import os, sys, zipfile

root, out = sys.argv[1], sys.argv[2]
paths = []
for d, dirs, files in os.walk(root):
    paths += [os.path.relpath(os.path.join(d, n), root) for n in dirs + files]
with zipfile.ZipFile(out, "w") as zf:
    for rel in sorted(paths, key=os.fsencode):
        full = os.path.join(root, rel)
        is_dir = os.path.isdir(full)
        info = zipfile.ZipInfo(rel + "/" if is_dir else rel, date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (os.lstat(full).st_mode & 0xFFFF) << 16 | (0x10 if is_dir else 0)
        if is_dir:
            zf.writestr(info, b"")
        else:
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as f:
                zf.writestr(info, f.read(), compresslevel=6)
PY

echo "==> $OUT ($(du -h "$OUT" | cut -f1))"
