"""Path to the bundled Assurance service model."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping, Optional

#: botocore expects ``<data path>/<service>/<api version>/service-2.json``.
SERVICE_NAME = "assurance"
API_VERSION = "2022-07-26"

_DATA_DIR = Path(__file__).resolve().parent / "aws_models"

ENV_VAR = "AWS_DATA_PATH"


class ModelNotFound(RuntimeError):
    """The model did not ship with this installation."""


def model_path(check: bool = True) -> Path:
    """Return the directory to put on ``AWS_DATA_PATH``."""
    if check:
        expected = _DATA_DIR / SERVICE_NAME / API_VERSION / "service-2.json"
        if not expected.is_file():
            raise ModelNotFound(
                f"no Assurance service model at {expected}. Expected it to ship "
                f"with this package; reinstall, or run from a source checkout."
            )
    return _DATA_DIR


def is_on_data_path(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return True if ``AWS_DATA_PATH`` already includes the model directory."""
    raw = (os.environ if env is None else env).get(ENV_VAR, "")
    # Compare resolved paths so symlinks and /tmp vs /private/tmp match.
    ours = model_path(check=False).resolve()
    for entry in raw.split(os.pathsep):
        if not entry:
            continue
        try:
            if Path(entry).expanduser().resolve() == ours:
                return True
        except (OSError, ValueError, RuntimeError):
            # embedded null, unresolvable ~user, or a path the OS rejects
            continue
    return False


def remedy() -> str:
    """Return a message explaining why ``UnknownServiceError`` was raised."""
    try:
        path = model_path()
    except ModelNotFound as e:
        return f"{e}"
    if is_on_data_path():
        return (
            f"{ENV_VAR} already includes {path}, so the model is present but was "
            f"not loaded. botocore reads {ENV_VAR} once, at import. Check it is "
            f"exported by the parent process and not set from inside Python."
        )
    return (
        f"{ENV_VAR} does not include the bundled Assurance model. botocore reads "
        f"it at import time, so export it before Python starts:\n"
        f'  export {ENV_VAR}="{path}"'
    )


def main(argv: Optional[list[str]] = None) -> int:
    """Print the model directory."""
    try:
        print(model_path())
    except ModelNotFound as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
