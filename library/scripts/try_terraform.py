#!/usr/bin/env python3
"""Manual smoke test for the Terraform connector — no AWS, no Assurance.

Usage (from the repo root, with your HCP token exported in the SAME shell):

    export TFC_TOKEN=...
    PYTHONPATH=. python3 scripts/try_terraform.py \
        https://app.terraform.io/app/<org>/workspaces/<name>
    PYTHONPATH=. python3 scripts/try_terraform.py \
        https://app.terraform.io/app/<org>

For Terraform Enterprise, also export TFC_HOST=<your host>.

Pass one or more workspace/org URLs. Prints each evidence document it would
produce (OK) or the reason it was skipped (SKIP). Never prints the token.
"""

import os
import sys

from assurance.connectors.terraform import TerraformConnector


def main(urls):
    if not urls:
        print("usage: try_terraform.py <terraform-url> [<terraform-url> ...]",
              file=sys.stderr)
        return 2
    cfg = {"token": "env:TFC_TOKEN"}
    if os.environ.get("TFC_HOST"):
        cfg["host"] = os.environ["TFC_HOST"]
    connector = TerraformConnector.from_config(cfg)
    for url in urls:
        print("\n== " + url)
        docs = list(connector.fetch(url))
        if not docs:
            print("  (no documents produced)")
        for d in docs:
            tag = "OK  " if d.accepted else "SKIP " + d.skip.value
            print("  [%s] %s  evidence=%s"
                  % (tag, d.name, d.provenance.get("evidence")))
            if d.accepted:
                preview = d.content[:160].decode(errors="replace").replace("\n", " ")
                print("        " + preview)
            elif d.note:
                print("        note: " + d.note)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
