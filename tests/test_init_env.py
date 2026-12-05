import os
import runpy
from pathlib import Path

import pytest


def test_secret_generator_creates_private_file_without_overwriting(tmp_path):
    source = Path(__file__).resolve().parents[1] / "scripts" / "init_env.py"
    copied = tmp_path / "scripts" / "init_env.py"
    copied.parent.mkdir()
    copied.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    runpy.run_path(str(copied), run_name="__main__")
    target = tmp_path / ".env"
    original = target.read_text(encoding="utf-8")
    fields = dict(line.split("=", 1) for line in original.splitlines())
    assert len(fields["JWT_SECRET"]) == 64
    assert len(fields["BOOTSTRAP_PASSWORD"]) == 48
    assert fields["BOOTSTRAP_USERNAME"] == "labuser"
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
    with pytest.raises(SystemExit):
        runpy.run_path(str(copied), run_name="__main__")
    assert target.read_text(encoding="utf-8") == original
