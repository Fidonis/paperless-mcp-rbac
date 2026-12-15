"""The vendored kit: kit.lock, the vendor folder and src/uv.lock name the same file."""

from __future__ import annotations

import hashlib
import tomllib
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_kit_lock_folder_and_uv_lock_agree() -> None:
    lock = tomllib.loads((ROOT / "kit.lock").read_text(encoding="utf-8"))
    version = lock["version"]
    (wheel,) = [entry for entry in lock["files"] if entry["path"].endswith(".whl")]
    vendored = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "vendor").rglob("*.whl"))
    assert vendored == [wheel["path"]]
    assert f"/{version}/" in wheel["path"]

    digest = hashlib.sha256((ROOT / wheel["path"]).read_bytes()).hexdigest()
    assert digest == wheel["sha256"]

    uv_lock = tomllib.loads((ROOT / "src" / "uv.lock").read_text(encoding="utf-8"))
    (kit,) = [p for p in uv_lock["package"] if p["name"] == "papaia-kit"]
    assert kit["version"] == version
    assert kit["source"] == {"path": f"../{wheel['path']}"}
    assert {"filename": Path(wheel["path"]).name, "hash": f"sha256:{digest}"} in [
        {"filename": w["filename"], "hash": w["hash"]} for w in kit["wheels"]
    ]

    pyproject = tomllib.loads((ROOT / "src" / "pyproject.toml").read_text(encoding="utf-8"))
    assert f"papaia-kit=={version}" in pyproject["project"]["dependencies"]
    assert pyproject["tool"]["uv"]["sources"]["papaia-kit"] == {"path": f"../{wheel['path']}"}
    assert metadata.version("papaia-kit") == version
