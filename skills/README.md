# Skills for agent marketplaces

crewbelt-guard repackaged as two standalone skills, each a folder with `SKILL.md` at its root
(name and description in the frontmatter), for marketplaces such as Agensi.

| Skill | Works in | What it does |
|---|---|---|
| `process-match-guard` | Claude Code | Installs the hook in this repo, which blocks `pkill -f`, `pgrep -f` and `killall -r` |
| `safe-process-control` | Any agent (Cursor, Copilot, Claude Code, ...) | Instructions: track your own PIDs, never match by full command line |

Build the upload zips (one per skill, `SKILL.md` at the zip root):

```bash
python3 skills/build_zips.py
```

They land in `dist/`, which git ignores. Rebuild after any change to `process_match_guard.py`.
Listing text must not link off-platform on Agensi, so the skills carry no store links.
