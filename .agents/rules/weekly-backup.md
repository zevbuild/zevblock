# Weekly Repository Backup Rule — ZevBlock

This rule defines the safe, repeatable weekly backup process for **ZevBlock**.

## Schedule & Storage Location

- **Cadence:** Run **once per week** (same day each week, and optionally before major releases or refactors).
- **Storage Location:** **Outside the repository** in the sibling folder:
  ```text
  ..\zevblock-backups\<YYYY-MM-DD>\
  ```
  If a backup already exists for the same day, the script creates a timestamped subfolder `YYYY-MM-DD_HHMMSS` instead of overwriting the earlier snapshot.
- **Safety Guard:** `scripts/backup.ps1` refuses to run if `-BackupRoot` resolves inside or equal to the repository root.

## Retention Policy

- Keeps the **latest 8** strictly date-named backup folders (`YYYY-MM-DD` or `YYYY-MM-DD_HHMMSS`).
- Older date-named folders are pruned automatically after a successful backup.
- Unrelated folders inside the backup root are **never deleted or modified**.
- Override temporarily with `-KeepCount <N>` (must be `>= 1`).

## Privacy & Never-Commit Rules

- **Never commit backups** (`*.bundle`, `*.bak`, `backup-manifest.txt`, `zevblock-*.zip`, `*-backup.json`, `*-backups/`).
- **No secrets in backups:** ZevBlock secrets such as `.env`, `debug.keystore`, `*.jks`, and `local.properties` are excluded from both `git bundle` and `git archive` (do not track or place them inside the backup folder).
- **No PII / Zero-Telemetry Alignment:** ZevBlock is 100% on-device. If you ever pass `-DataJson`, confirm the export contains no unencrypted secrets, passwords, tokens, or personal user data before copying it to cloud storage.
- **Private Offsite Storage Only:** When uploading a dated backup folder to Google Drive / OneDrive, use a private folder (never a public share link) or an encrypted external USB drive.

## Usage Examples (Windows PowerShell 5.1)

Standard weekly backup (creates bundle, snapshot zip, manifest, and enforces retention):
```powershell
.\scripts\backup.cmd
```

Dry run (previews validation, planned artifacts, and retention pruning with zero disk changes):
```powershell
.\scripts\backup.cmd -DryRun
```

Backup including a UTF-8 JSON export (validated before writing to disk; top-level key/array counts logged in manifest):
```powershell
.\scripts\backup.cmd -DataJson "C:\path\to\export.json"
```

Custom backup location or retention count:
```powershell
.\scripts\backup.cmd -BackupRoot "D:\Backups\zevblock-backups" -KeepCount 12
```

## What Is Backed Up vs. Excluded

| Included | Excluded |
| --- | --- |
| Full Git history, branches, and tags (`zevblock-<stamp>.bundle`, verified with `git bundle verify`) | `.git/` inside the snapshot zip (kept only in the `.bundle`) |
| Clean tracked `HEAD` snapshot (`zevblock-<stamp>-head.zip` via `git archive`) | Untracked files and ignored secrets (`.env`, `local.properties`, `debug.keystore`, `*.jks`) |
| Optional validated UTF-8 JSON export passed via `-DataJson` | Uncommitted/unstaged working-tree edits (script warns if `git status --porcelain` is non-empty) |
| `backup-manifest.txt` (UTF-8 no BOM) with timestamps, commit SHAs, version/tag info, artifact sizes, SHA-256 checksums, and offsite checklist | Build outputs and caches (`.gradle/`, `build/`, `.kotlin/`, `.cxx/`) |

> **Tip:** Commit or stash local changes before running a weekly backup, since `git bundle` and `git archive` capture committed `HEAD` only.

## Monthly Restore Verification Guide

Once a month, verify your latest backup in a **temporary folder outside the repository**:

1. Verify the bundle integrity:
   ```powershell
   git bundle verify "..\zevblock-backups\<YYYY-MM-DD>\zevblock-<YYYY-MM-DD>.bundle"
   ```
2. Perform a test clone from the bundle:
   ```powershell
   git clone "..\zevblock-backups\<YYYY-MM-DD>\zevblock-<YYYY-MM-DD>.bundle" "$env:TEMP\zevblock-test-restore"
   ```
3. Confirm expected branch, latest commit, and tags inside the test clone:
   ```powershell
   git -C "$env:TEMP\zevblock-test-restore" status
   git -C "$env:TEMP\zevblock-test-restore" log -n 5 --oneline
   git -C "$env:TEMP\zevblock-test-restore" tag --sort=-creatordate | Select-Object -First 5
   ```
4. Cross-check SHA-256 checksums against `backup-manifest.txt`:
   ```powershell
   Get-FileHash "..\zevblock-backups\<YYYY-MM-DD>\zevblock-<YYYY-MM-DD>.bundle" -Algorithm SHA256
   Get-FileHash "..\zevblock-backups\<YYYY-MM-DD>\zevblock-<YYYY-MM-DD>-head.zip" -Algorithm SHA256
   ```
5. Clean up the temporary test clone:
   ```powershell
   Remove-Item "$env:TEMP\zevblock-test-restore" -Recurse -Force
   ```
