#!/usr/bin/env python3
"""Build one upload zip per skill for Agensi: SKILL.md at the zip root.

process-match-guard also gets scripts/process_match_guard.py and LICENSE copied
from the repo root, so a rebuild always ships the current hook.

Usage: python3 skills/build_zips.py   (writes dist/*.zip)
"""
from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
DIST = ROOT / "dist"
EXTRA = {
    "process-match-guard": {
        "scripts/process_match_guard.py": ROOT / "process_match_guard.py",
        "LICENSE": ROOT / "LICENSE",
    },
    "safe-process-control": {"LICENSE": ROOT / "LICENSE"},
}
FIXED_TIME = (2026, 1, 1, 0, 0, 0)  # stable zips: same input, same bytes


def add(zf: zipfile.ZipFile, arcname: str, src: Path) -> None:
    info = zipfile.ZipInfo(arcname, FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o755 if arcname.endswith(".py") else 0o644) << 16
    zf.writestr(info, src.read_bytes())


def main() -> None:
    DIST.mkdir(exist_ok=True)
    for skill_dir in sorted(p for p in SKILLS.iterdir() if (p / "SKILL.md").is_file()):
        out = DIST / f"{skill_dir.name}.zip"
        with zipfile.ZipFile(out, "w") as zf:
            for f in sorted(skill_dir.rglob("*")):
                if f.is_file():
                    add(zf, f.relative_to(skill_dir).as_posix(), f)
            for arc, src in EXTRA.get(skill_dir.name, {}).items():
                add(zf, arc, src)
        print(f"{out.relative_to(ROOT)}  {out.stat().st_size} bytes")


if __name__ == "__main__":
    main()
