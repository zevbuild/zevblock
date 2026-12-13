# Father-of-Main Release Rules (ZevBlock)

> **MANDATORY:** All contributors and AI agents working in this repository MUST follow the Father-of-Main release workflow for `main`.

## The 5 Mandatory Rules

1. **Never run raw `git push origin main` or `--force`.**
   All pushes to `main` are guarded by `.githooks/pre-push`, which blocks deletions, non-fast-forward updates, and untagged pushes.
2. **Always release via `.\scripts\release.cmd -Message "<summary>"`.**
   This creates the canonical `vYYYY.MM.DD.N` annotated tag, syncs versions, updates release logs, runs the static audit gate, commits, tags, and pushes `main` + the tag together.
3. **Never manually edit `version.json`, `app/build.gradle.kts` (`versionCode`/`versionName`), or `sw.js` version strings before a release.**
   The release and rollback scripts automatically manage and synchronize these version fields.
4. **Never auto-commit or release without explicit user approval.**
   Always preview with `-DryRun` or ask the user before running a live release or rollback.
5. **Always use `.\scripts\rollback.cmd` for forward rollbacks.**
   Never use `git reset --hard` or `git push --force` on `main`. Rollbacks restore tracked files from a target tag forward while preserving `scripts/`, `.githooks/`, `.agents/`, `brain/`, and `CHANGELOG.md`, then cut a new monotonic `vYYYY.MM.DD.N` release and `versionCode`.

---

## Quick Reference Commands

| Command | Purpose |
| --- | --- |
| `.\scripts\setup-hooks.cmd` | Enable `.githooks/pre-push` (`git config core.hooksPath .githooks`). |
| `.\scripts\release.cmd -DryRun -Message "<summary>"` | Preview next tag, `versionCode`, `versionName`, and static audit without modifying files or git. |
| `.\scripts\release.cmd -Message "<summary>"` | Execute a full gated release (prompts for confirmation). |
| `.\scripts\release.cmd -Message "<summary>" -Yes` | Run a release without the interactive confirmation prompt (only after explicit user approval). |
| `.\scripts\release.cmd -Message "<summary>" -SkipAudit` | Skip the static audit gate (emergency use only). |
| `.\scripts\rollback.cmd -DryRun` | Preview a forward-only rollback without modifying files or git. |
| `.\scripts\rollback.cmd -ToTag <tag> -Message "<summary>"` | Forward-rollback tracked files to `<tag>` and publish a new `vYYYY.MM.DD.N` release. |
| `.\scripts\history.cmd` | List recent `vYYYY.MM.DD.N` release tags (add `-All` for legacy `v*-stable` tags). |
| `.\scripts\history.cmd -Tag <t1> -CompareWith <t2>` | Inspect commits and diff summary between two tags. |
| `.\scripts\history.cmd -CheckLive` | Compare live GitHub `version.json` with local `version.json` and `HEAD`. |

---

## Automated Version Sync & Static Audit Gate

- **Android Version Auto-Sync**: Every release and rollback increments `versionCode` by `1` and sets `versionName` to `<YYYY.MM.DD.N>` in `app/build.gradle.kts`, keeping `version.json` and `CHANGELOG.md` in sync. (If `sw.js` is ever present, its `VERSION`/`CACHE_VERSION` strings are also updated.)
- **Fast Static Audit Gate**: Before releasing or finalizing a rollback, `Invoke-StaticAudit` runs lightweight checks (no Gradle build/tests required): verifies required files (`version.json`, `CHANGELOG.md`, `app/build.gradle.kts`, `.githooks/pre-push`, `gradlew.bat`), validates `version.json` keys, parses Android `versionCode`/`versionName`, checks tracked text files for unresolved conflict markers, and ensures no sensitive files (`.env`, `*.jks`, `*.keystore`) are staged.

## Compatibility with `AGENT_RULES.md` and `brain/CHANGELOG.md`

- Root `CHANGELOG.md` is the **machine-managed release log** updated automatically by `release.cmd` and `rollback.cmd`.
- `brain/CHANGELOG.md` remains the **mandatory AI Change Lock Ledger** required by `AGENT_RULES.md`. Continue prepending AI Change Lock entries there for every codebase task without deleting previous entries.
