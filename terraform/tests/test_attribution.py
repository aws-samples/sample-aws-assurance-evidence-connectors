"""Behaviour of scripts/attribution.py on a synthetic staging directory.

No build and no network: each test lays out a few dist-info directories the way
pip does, then runs the inventory, screening and rendering on them.
"""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import attribution  # noqa: E402

MANIFEST = {
    "first_party": ["ours"],
    "license_overrides": {},
    "static": [],
    "files": {"THIRD-PARTY-LICENSES.txt": None},
}
POLICY = {
    "licenses": {"MIT": "approved", "Apache-2.0": "approved",
                 "LGPL-3.0-only": "review_required", "MPL-2.0": "review_required"},
    "reviews": {},
}


def _dist(root: Path, name: str, version: str, license_line: str, code: str,
          license_text="Copyright (c) 2020 Someone\r\nPermission is granted.\r\n"):
    di = root / f"{name}-{version}.dist-info"
    (di / "licenses").mkdir(parents=True)
    (di / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n{license_line}\n")
    (di / "licenses" / "LICENSE").write_text(license_text, newline="")
    (root / code).mkdir()
    (root / code / "__init__.py").write_text("")
    (di / "RECORD").write_text(f"{code}/__init__.py,,\n{di.name}/METADATA,,\n")


class AttributionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _dist(self.root, "alpha", "1.0", "License-Expression: MIT", "alpha")
        _dist(self.root, "ours", "2.0", "License-Expression: MIT-0", "ours")
        self.m = copy.deepcopy(MANIFEST)
        self.policy = copy.deepcopy(POLICY)

    def tearDown(self):
        self.tmp.cleanup()

    def run_inventory(self):
        return attribution.inventory(attribution.Source(self.root), self.m)

    def test_first_party_is_not_listed_as_third_party(self):
        components, problems = self.run_inventory()
        self.assertEqual([c["name"] for c in components], ["alpha"])
        self.assertEqual(problems, [])

    def test_an_unowned_top_level_entry_is_an_error(self):
        (self.root / "vendored.py").write_text("x = 1\n")
        _, problems = self.run_inventory()
        self.assertTrue(any("'vendored.py'" in p for p in problems), problems)

    def test_crlf_license_text_renders_the_same_as_it_reads_back(self):
        components, _ = self.run_inventory()
        doc = attribution.render(components, self.m)
        self.assertNotIn("\r", doc)
        self.assertIn("Copyright (c) 2020 Someone", doc)

    def test_bare_spdx_license_field_is_accepted_and_prose_is_not(self):
        _dist(self.root, "beta", "1.0", "License: Apache-2.0", "beta")
        _dist(self.root, "gamma", "1.0", "License: Apache 2.0", "gamma")
        components, problems = self.run_inventory()
        self.assertEqual({c["name"]: c["license"] for c in components}["beta"], "Apache-2.0")
        self.assertTrue(any(p.startswith("gamma:") for p in problems), problems)

    def test_review_required_license_without_a_review_is_pending(self):
        _dist(self.root, "lg", "1.0", "License-Expression: LGPL-3.0-only", "lg")
        components, _ = self.run_inventory()
        unlisted, pending = attribution.screen(components, self.policy)
        self.assertEqual(unlisted, [])
        self.assertTrue(any(p.startswith("lg 1.0") for p in pending), pending)

    def test_a_recorded_review_clears_the_license(self):
        _dist(self.root, "mp", "1.0", "License-Expression: MPL-2.0", "mp")
        self.policy["reviews"]["MPL-2.0"] = {"reference": "x", "basis": "y"}
        components, _ = self.run_inventory()
        self.assertEqual(attribution.screen(components, self.policy), ([], []))

    def test_or_expression_needs_one_approved_branch(self):
        _dist(self.root, "dual", "1.0", "License-Expression: LGPL-3.0-only OR MIT", "dual")
        components, _ = self.run_inventory()
        self.assertEqual(attribution.screen(components, self.policy), ([], []))

    def _with_binary(self, blob: bytes):
        (self.root / "alpha" / "_ext.so").write_bytes(blob)
        record = self.root / "alpha-1.0.dist-info" / "RECORD"
        record.write_text(record.read_text() + "alpha/_ext.so,,\n")
        self.m["static"] = [
            {"name": "TLS lib", "version": "1", "license": "MIT", "within": "alpha", "url": "u",
             "license_files": [], "detect": {"path": "alpha/_ext.so", "markers": ["TLSLIB 1 "]}},
            {"name": "crate", "version": "1", "license": "MIT", "within": "alpha", "url": "u",
             "license_files": [], "detect": {"path": "alpha/_ext.so", "markers": ["crate-1.0.0"]}},
        ]
        self.m["binary_scans"] = [{"path": "alpha/_ext.so",
                                   "pattern": r"registry/src/[^/]+/([a-z_-]+-[0-9]+\.[0-9]+\.[0-9]+)",
                                   "require_one_of": ["TLSLIB 1 "]}]

    def test_compiled_in_components_are_listed_only_when_found(self):
        self._with_binary(b"..TLSLIB 1 ..registry/src/idx/crate-1.0.0/src/lib.rs..")
        components, problems = self.run_inventory()
        self.assertEqual(problems, [])
        self.assertEqual(sorted(c["name"] for c in components if c["within"]), ["TLS lib", "crate"])

    def test_a_different_linked_library_fails_rather_than_misattributes(self):
        """The AWS-LC build of cryptography must not get the OpenSSL notice."""
        self._with_binary(b"..OTHERLIB 9 ..registry/src/idx/crate-1.0.0/src/lib.rs..")
        components, problems = self.run_inventory()
        self.assertTrue(any("contains none of" in p for p in problems), problems)
        self.assertNotIn("TLS lib", [c["name"] for c in components])

    def test_an_unclaimed_crate_in_a_binary_is_an_error(self):
        self._with_binary(b"..TLSLIB 1 ..registry/src/idx/crate-1.0.0/..registry/src/idx/newdep-2.0.0/..")
        _, problems = self.run_inventory()
        self.assertTrue(any("newdep-2.0.0" in p for p in problems), problems)

    def test_variant_entries_are_documented_whichever_build_is_present(self):
        """The doc must not depend on whether a host got the AWS-LC or OpenSSL build."""
        self._with_binary(b"..TLSLIB 1 ..registry/src/idx/crate-1.0.0/..")
        self.m["static"].append(
            {"name": "Other TLS lib", "version": "2", "license": "MIT", "within": "alpha", "url": "u",
             "license_files": [], "variant": "other build",
             "detect": {"path": "alpha/_ext.so", "markers": ["OTHERLIB 2 "]}})
        self.m["binary_scans"][0]["require_one_of"].append("OTHERLIB 2 ")
        components, problems = self.run_inventory()
        self.assertEqual(problems, [])
        names = {c["name"]: c["within"] for c in components if c["within"]}
        self.assertEqual(names["Other TLS lib"], "alpha, other build")
        self.assertIn("TLS lib", names)

    def test_or_expression_with_an_unlisted_branch_passes_on_its_approved_branch(self):
        """Distributable under MIT; the unlisted alternative must not fail it."""
        _dist(self.root, "dual", "1.0", "License-Expression: EUPL-1.2 OR MIT", "dual")
        components, _ = self.run_inventory()
        self.assertEqual(attribution.screen(components, self.policy), ([], []))

    def test_or_expression_with_no_satisfied_branch_names_the_unlisted_one(self):
        _dist(self.root, "dual", "1.0", "License-Expression: EUPL-1.2 OR LGPL-3.0-only", "dual")
        components, _ = self.run_inventory()
        unlisted, _ = attribution.screen(components, self.policy)
        self.assertTrue(any("EUPL-1.2 is not in the policy" in u for u in unlisted), unlisted)

    def test_and_expression_with_an_unlisted_part_fails(self):
        _dist(self.root, "both", "1.0", "License-Expression: MIT AND EUPL-1.2", "both")
        components, _ = self.run_inventory()
        unlisted, _ = attribution.screen(components, self.policy)
        self.assertTrue(any("EUPL-1.2 is not in the policy" in u for u in unlisted), unlisted)

    def test_copyright_notices_are_statements_not_license_prose(self):
        keep = [
            "Copyright (c) 2020 Someone",
            "Copyright 2011-2017 Google Inc.",
            "Copyright Amazon.com, Inc. or its affiliates.",
            "Copyright (C) 2017 - 2021, Stephan Mueller <smueller@chronox.de>",
            "Copyright (c) The mlkem-native project authors",
            "© 2003 Bitstream, Inc.",
            "(c) 2020 Someone Else",
        ]
        drop = [
            "(c) You must retain, in the Source form of any Derivative Works",
            "COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER",
            "copyright notice that is included in or attached to the work",
            "copyright license to reproduce, prepare Derivative Works of,",
            "Copyright [yyyy] [name of copyright owner]",
            "Copyright Holder(s) and the Author(s) or with their explicit written",
            "copyright statement(s).",
        ]
        self.assertEqual(attribution._copyrights(["\n".join(keep + drop)]), keep)

    def test_license_not_in_policy_is_reported(self):
        _dist(self.root, "odd", "1.0", "License-Expression: EUPL-1.2", "odd")
        components, _ = self.run_inventory()
        unlisted, _ = attribution.screen(components, self.policy)
        self.assertTrue(any("EUPL-1.2 is not in the policy" in u for u in unlisted), unlisted)


class CommittedManifestTest(unittest.TestCase):
    """The committed manifest and document must agree with each other."""

    def test_write_and_check_do_not_depend_on_the_locale(self):
        """The document is UTF-8 whatever the build host's locale is."""
        import os
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _dist(root / "src", "accent", "1.0", "License-Expression: MIT", "accent",
                  license_text="Copyright (c) 2020 Andrés © ≥\n")
            doc = root / "DOC.txt"
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps(MANIFEST), encoding="utf-8")
            env = {**os.environ, "LC_ALL": "C", "LANG": "C",
                   "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0"}
            # Run the script's main() with the test manifest, in a fresh
            # interpreter whose preferred encoding is ASCII.
            runner = (
                "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                "import attribution; attribution.MANIFEST = Path(sys.argv[2]); "
                "sys.exit(attribution.main(sys.argv[3:]))"
            )
            for mode in ("--write", "--check"):
                r = subprocess.run(
                    [sys.executable, "-X", "utf8=0", "-c", runner, str(ROOT / "scripts"),
                     str(manifest), str(root / "src"), mode, str(doc)],
                    env=env, capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Andrés © ≥", doc.read_text(encoding="utf-8"))

    def test_every_static_and_file_license_text_exists(self):
        m = json.loads(attribution.MANIFEST.read_text())
        for spec in m["static"] + [v for v in m["files"].values() if v]:
            for f in spec["license_files"]:
                self.assertTrue((attribution.LICENSE_DIR / f).is_file(), f)

    def test_the_document_is_committed(self):
        self.assertTrue((ROOT / "THIRD-PARTY-LICENSES.txt").is_file())


if __name__ == "__main__":
    unittest.main()
