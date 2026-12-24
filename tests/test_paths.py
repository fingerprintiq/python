from __future__ import annotations

import json
from pathlib import Path

import pytest

from fingerprintiq.sentinel._paths import mask_path

CASES = json.loads((Path(__file__).parent / "fixtures" / "paths.json").read_text())


@pytest.mark.parametrize(("path", "masked"), CASES.items())
def test_mask_path(path: str, masked: str) -> None:
    assert mask_path(path) == masked
    # The API masks again on arrival, which must change nothing.
    assert mask_path(masked) == masked
