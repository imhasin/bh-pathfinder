# CLAUDE.md — bh-pathfinder

Standalone BloodHound quick-win hunter and Domain Admins path finder over collector zip/JSON (bloodhound-python, SharpHound, NetExec) or live neo4j: shortest paths to DA, paths from owned principals, quick-win misconfigurations, PingCastle-style audit. Python >=3.9 (networkx), CLI `bh-pathfinder`.

## Commands

```bash
make install            # pip install -e '.[dev]' (pytest, pytest-cov, neo4j driver)
make test               # pytest -q
make test-adversarial   # -m adversarial
make coverage           # --cov-fail-under=84 (CI also runs a job at 86)
make golden             # UPDATE_GOLDEN=1 pytest tests/test_golden.py; review the diff
make test-neo4j         # live neo4j at bolt://127.0.0.1:7687; WIPES the DB (BH_NEO4J_ALLOW_WIPE=1)
make benchmark          # bench/scale/run_scale.py, 1k-50k nodes
make benchmark-quick
pip install -r requirements.txt && mkdocs build --strict   # docs (CI)
```

Makefile uses `PYTHON ?= python3`. No linter is configured in CI.

## Layout

- `src/bh_pathfinder/` — `cli.py`, `ingest.py`, `safeio.py` (0600 report writes, control-char stripping), `schema.py`, `graphmodel.py`, `pathfinding.py`, `quickwins.py`, `misconfigs.py`, `adcs.py`, `exposure.py`, `explain.py`, `render.py`, `html_report.py`, `export.py`, `neo4j_source.py`
- `tests/` — pytest (`adversarial` marker); `sample_data/`, `planted/`, `boxes/`, `golden/`, synthetic `corp_local_sample.zip`
- `bench/` — scale benchmark, ground truth; `docs/` + `mkdocs.yml`
- CI: `.github/workflows/ci.yml`, `deploy.yml`

## Conventions

- `main` is protected by a ruleset (PR required, `Analyze (python)` check, signed commits, restricted updates). Work on a branch and open a PR; imhasin merges. Never push to `main` directly.
- AD data is attacker-influenced: strip control characters via `safeio.strip_control()`; write reports/exports with `safeio.write_private()` (0600). Treat collector zips as untrusted (zip-slip, size and member caps).
- HTML report escapes all graph-derived strings.
- `test-neo4j` only against a disposable local instance.
- Sample data is synthetic; never commit real collector output.
- Version comes from git tags (hatch-vcs). Record user-visible changes in `CHANGELOG.md`.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
