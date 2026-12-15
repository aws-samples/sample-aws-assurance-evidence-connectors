#!/usr/bin/env python3
"""Generate and check THIRD-PARTY-LICENSES.txt for the Lambda deployment zip.

The deployment zip bundles open-source packages, and their licenses require
attribution. This script builds the attribution document from the zip itself,
so the document lists what ships and nothing else -- not what requirements.in
intends, not what a developer's virtualenv happens to hold.

  attribution.py SOURCE --write THIRD-PARTY-LICENSES.txt
  attribution.py SOURCE --check THIRD-PARTY-LICENSES.txt [--policy POLICY.json]

SOURCE is the built zip or the unzipped staging directory (build.sh passes the
directory, before zipping).

--check fails when:
  * the document differs from what SOURCE produces (regenerate with `make attribution`),
  * a top-level zip entry is owned by no package and not listed in the manifest
    (something was bundled without attribution),
  * a compiled binary links a library, or holds a Rust crate, that the
    manifest does not describe.

--policy POLICY.json additionally checks every license against a policy:
  {"licenses": {"<SPDX id>": "approved" | "review_required"},
   "reviews":  {"<SPDX id>": {"reference": "...", "basis": "..."}}}
and fails on a license the policy does not list, or one that is
review_required with no entry under "reviews". The policy is supplied by
whoever distributes the zip; this package does not carry one.

Standard library only: it runs on the build host before any dependency exists.
"""

from __future__ import annotations

import argparse
import email.parser
import json
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "third-party" / "manifest.json"
LICENSE_DIR = HERE / "third-party"

#: Files inside a dist-info that carry license or notice text.
_LICENSE_FILE = re.compile(r"(^|/)(LICEN[CS]E|COPYING|NOTICE|AUTHORS)[^/]*$", re.I)
#: Lines that state a copyright. Basic Attribution Instructions require every
#: copyright statement present in the package to appear in the notice.
#:
#: A statement is "Copyright" followed by (c), ©, a year, or a capitalised
#: holder ("Copyright Amazon.com, Inc."), or a bare © / (c) followed by a year.
#: License prose that merely starts a line with the word -- "copyright notice",
#: "COPYRIGHT HOLDERS BE LIABLE", Apache's clause "(c) You must retain", its
#: "Copyright [yyyy]" template -- is not a statement and is left out.
_COPYRIGHT = re.compile(
    r"^\s*(?:"
    r"(?i:copyright)\s*:?\s*(?:\([cC]\)|©|\d{4}|"
    r"(?!(?i:holders?|notices?|licen[cs]es?|owners?|statements?)\b)[A-Z])"
    r"|(?:©|\([cC]\))\s*\d{4}"
    r")"
)
_TEMPLATE = re.compile(r"\[yyyy\]|\[name of copyright owner\]", re.I)
_SPDX_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*-[A-Za-z0-9.+-]+$|^MIT$|^ISC$|^Zlib$")
_RULE = "=" * 78



class Source:
    """Read-only view of the zip or the staging directory, with POSIX paths."""

    def __init__(self, path: Path):
        self.path = path
        if path.is_dir():
            self._names = sorted(
                p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file()
            )
            self._read = lambda n: (path / n).read_bytes()
        elif zipfile.is_zipfile(path):
            z = zipfile.ZipFile(path)
            self._names = sorted(n for n in z.namelist() if not n.endswith("/"))
            self._read = z.read
        else:
            raise SystemExit(f"attribution.py: {path} is neither a directory nor a zip")

    def names(self) -> list[str]:
        return self._names

    def read_bytes(self, name: str) -> bytes:
        return self._read(name)

    def text(self, name: str) -> str:
        # Some upstream license files use CRLF. Normalise, or the document
        # would read back differently from how it was written and --check
        # would report a stale file that is in fact current.
        raw = self._read(name).decode("utf-8", errors="replace")
        return raw.replace("\r\n", "\n").replace("\r", "\n")


def _split_expression(expr: str) -> tuple[str, list[str]]:
    """Return ("OR"|"AND"|"", ids) for a flat SPDX expression."""
    expr = expr.strip().strip("()")
    for op in (" OR ", " AND "):
        if op in expr:
            return op.strip(), [p.strip().strip("()") for p in expr.split(op)]
    return "", [expr]


def _copyrights(texts: list[str]) -> list[str]:
    seen: list[str] = []
    for t in texts:
        for line in t.splitlines():
            line = line.strip()
            if _COPYRIGHT.match(line) and not _TEMPLATE.search(line) and line not in seen:
                seen.append(line)
    return seen


def _project_url(meta) -> str:
    for value in meta.get_all("Project-URL") or []:
        label, _, url = value.partition(",")
        if label.strip().lower() in ("source", "code", "repository", "homepage"):
            return url.strip()
    if meta.get("Home-page"):
        return meta["Home-page"].strip()
    return f"https://pypi.org/project/{meta['Name']}/{meta['Version']}/"


def inventory(src: Source, manifest: dict) -> tuple[list[dict], list[str]]:
    """Return (components, problems). Components are sorted, so output is stable."""
    problems: list[str] = []
    names = src.names()
    dist_infos = sorted({n.split("/")[0] for n in names if n.split("/")[0].endswith(".dist-info")})
    first_party = {p.lower() for p in manifest["first_party"]}
    overrides = {k.lower(): v for k, v in manifest["license_overrides"].items()}

    owned: set[str] = set()
    components: list[dict] = []
    for d in dist_infos:
        meta = email.parser.Parser().parsestr(src.text(f"{d}/METADATA"))
        record = f"{d}/RECORD"
        if record in names:
            for row in src.text(record).splitlines():
                path = row.rsplit(",", 2)[0]
                if path:
                    owned.add(PurePosixPath(path).parts[0])
        owned.add(d)
        name = meta["Name"]
        if name.lower() in first_party:
            continue
        override = overrides.get(name.lower())
        lic = (override or {}).get("license") or meta.get("License-Expression")
        # Older metadata puts the license in the free-text License field. Take it
        # only when it is already a bare SPDX id ("MIT", "MPL-2.0"); prose such
        # as "Apache 2.0" needs an override, so a guess never reaches the document.
        if not lic and _SPDX_ID.match((meta.get("License") or "").strip()):
            lic = meta["License"].strip()
        if not lic:
            problems.append(
                f"{name}: METADATA has no License-Expression; add a license_overrides entry "
                f"naming the SPDX id read from its license file"
            )
            lic = "UNKNOWN"
        files = sorted(n for n in names if n.startswith(d + "/") and _LICENSE_FILE.search(n))
        if not files:
            problems.append(f"{name}: no license file in {d}; attribution needs the license text")
        texts = [(PurePosixPath(f).name, src.text(f)) for f in files]
        components.append({
            "name": name, "version": meta["Version"], "license": lic,
            "url": _project_url(meta), "within": None, "texts": texts,
        })

    # Compiled-in code has no metadata, so each static entry names strings that
    # prove it is in the binary. The same cryptography version is built two
    # ways: linked against AWS-LC (the prebuilt zip) or OpenSSL (public PyPI).
    # Entries that belong to one of those builds carry a "variant" and are
    # always documented, labelled with it, so the document is the same whichever
    # build a host produced. Every other entry is documented only when found.
    # Either way the binary must match a described build, and every Rust crate
    # in it must be claimed, or the check fails rather than misattribute.
    binaries: dict[str, bytes] = {}
    for scan in manifest.get("binary_scans", []):
        if scan["path"] in names:
            binaries[scan["path"]] = src.read_bytes(scan["path"])

    def found(entry) -> bool:
        det = entry.get("detect")
        if not det:
            return True
        blob = binaries.get(det["path"])
        return blob is not None and any(m.encode() in blob for m in det["markers"])

    within_shipped = {c["name"] for c in components}
    present = [e for e in manifest["static"]
               if found(e) or (e.get("variant") and e["within"] in within_shipped)]
    for scan in manifest.get("binary_scans", []):
        blob = binaries.get(scan["path"])
        if blob is None:
            continue
        claimed = {m for e in manifest["static"] if (e.get("detect") or {}).get("path") == scan["path"]
                   and found(e) for m in e["detect"]["markers"]}
        if not any(m.encode() in blob for m in scan["require_one_of"]):
            problems.append(
                f"{scan['path']} contains none of {scan['require_one_of']}; it links a library "
                f"the manifest does not describe. Inspect it (strings | grep -E 'OpenSSL|AWS-LC') "
                f"and add 'static' entries for what it contains"
            )
        for crate in sorted({m.decode() for m in re.findall(scan["pattern"].encode(), blob)}):
            if crate not in claimed:
                problems.append(
                    f"{scan['path']} contains {crate}, which has no 'static' entry; add one with its license"
                )

    for entry in present:
        within = entry["within"] + (f", {entry['variant']}" if entry.get("variant") else "")
        components.append({
            "name": entry["name"], "version": entry["version"], "license": entry["license"],
            "url": entry["url"], "within": within,
            "texts": [(f, (LICENSE_DIR / f).read_text(encoding="utf-8")) for f in entry["license_files"]],
        })
    within = {c["within"].split(",")[0] for c in components if c["within"]}
    shipped = {c["name"] for c in components if not c["within"]}
    for w in sorted(within - shipped):
        problems.append(f"manifest static entries name '{w}', which is not in the zip; remove or update them")

    top = sorted({n.split("/")[0] for n in names})
    for entry in top:
        if entry in owned:
            continue
        if entry not in manifest["files"]:
            problems.append(
                f"'{entry}' is in the zip but no package owns it and the manifest does not list it; "
                f"add it to 'files' with its license, or to 'files' as null if it is first-party"
            )
            continue
        spec = manifest["files"][entry]
        if spec is None:
            continue
        components.append({
            "name": spec["name"], "version": spec["version"], "license": spec["license"],
            "url": spec["url"], "within": None,
            "texts": [(PurePosixPath(f).name, (LICENSE_DIR / f).read_text(encoding="utf-8")) for f in spec["license_files"]],
        })

    components.sort(key=lambda c: (c["within"] or c["name"]).lower() + "\0" + (c["name"].lower() if c["within"] else ""))
    return components, problems


def screen(components: list[dict], policy: dict) -> tuple[list[str], list[str]]:
    """Return (unlisted, pending_review) messages for the policy.

    A license id is satisfied when the policy approves it, or marks it
    review_required and records a review. "A OR B" needs one satisfied branch,
    and then an unlisted alternative is not an error: the component can be
    distributed under the branch that is satisfied. "A AND B" needs every part.
    """
    status = policy.get("licenses", {})
    reviews = policy.get("reviews", {})
    unlisted: list[str] = []
    pending: list[str] = []
    for c in components:
        op, ids = _split_expression(c["license"])
        missing = [i for i in ids if i not in status]
        satisfied = [i for i in ids if i in status
                     and (status[i] == "approved" or (status[i] == "review_required" and i in reviews))]
        if op == "OR" and satisfied:
            continue
        if op != "OR" and len(satisfied) == len(ids):
            continue
        for i in missing:
            unlisted.append(f"{c['name']} {c['version']}: license {i} is not in the policy")
        if not missing:
            pending.append(
                f"{c['name']} {c['version']} is {c['license']}, which the policy marks "
                f"review_required, and the policy records no review for it"
            )
    return unlisted, pending


def render(components: list[dict], manifest: dict) -> str:
    out: list[str] = []
    out.append("THIRD-PARTY SOFTWARE NOTICES AND INFORMATION")
    out.append("")
    out.append("The AWS Lambda deployment package assurance-evidence-import.zip includes the")
    out.append("third-party software listed below. Each component is distributed under its")
    out.append("own license, reproduced in full in this file. Components marked 'within' are")
    out.append("compiled into the named package's binary.")
    out.append("")
    out.append("This file is generated by scripts/attribution.py from the built zip.")
    out.append("Do not edit it by hand: run `make attribution`.")
    out.append("")
    out.append(_RULE)
    out.append("SUMMARY")
    out.append(_RULE)
    for c in components:
        label = f"{c['name']} {c['version']}"
        if c["within"]:
            label = f"  {label} (within {c['within']})"
        out.append(f"{label:<64} {c['license']}")
    for c in components:
        out.append("")
        out.append(_RULE)
        header = f"{c['name']} {c['version']}"
        if c["within"]:
            header += f" (within {c['within']})"
        out.append(header)
        out.append(f"License: {c['license']}")
        out.append(f"Source: {c['url']}")
        rights = _copyrights([t for _, t in c["texts"]])
        if rights:
            out.append("Copyright notices:")
            out.extend(f"  {r}" for r in rights)
        out.append(_RULE)
        for fname, text in c["texts"]:
            out.append(f"--- {fname} ---")
            out.append(text.rstrip("\n"))
            out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", type=Path, help="built zip or staging directory")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path, metavar="FILE")
    mode.add_argument("--check", type=Path, metavar="FILE")
    ap.add_argument("--policy", type=Path, metavar="POLICY_JSON",
                    help="also check every license against this policy (see above)")
    args = ap.parse_args(argv)
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    components, problems = inventory(Source(args.source), manifest)
    doc = render(components, manifest)

    print(f"{len(components)} third-party components in {args.source.name}")
    for c in components:
        indent = "    " if c["within"] else "  "
        print(f"{indent}{c['name']:<36} {c['version']:<14} {c['license']}")

    failed = False
    for p in problems:
        print(f"ERROR: {p}", file=sys.stderr)
        failed = True
    if args.policy:
        unlisted, pending = screen(components, json.loads(args.policy.read_text(encoding="utf-8")))
        for p in unlisted + pending:
            print(f"ERROR: {p}", file=sys.stderr)
            failed = True
        if not (unlisted or pending):
            print(f"license policy: every license is approved or reviewed ({args.policy.name})")

    if args.write:
        args.write.write_text(doc, encoding="utf-8")
        print(f"wrote {args.write}")
        return 1 if failed else 0

    current = args.check.read_text(encoding="utf-8") if args.check.exists() else ""
    if current != doc:
        print(f"ERROR: {args.check} is out of date for {args.source.name}. "
              f"Run `make attribution` and commit the result.", file=sys.stderr)
        failed = True
    print("attribution check: " + ("FAILED" if failed else "PASSED"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
