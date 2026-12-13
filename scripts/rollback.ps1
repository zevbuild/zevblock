<#
.SYNOPSIS
    Performs a forward-only rollback to a previous release tag.

.DESCRIPTION
    Restores repository files from a target tag onto main as a NEW forward commit
    and NEW vYYYY.MM.DD.N tag. Never runs git reset --hard or git push --force.
    Preserves protected paths: scripts/, .githooks/, .agents/, brain/, CHANGELOG.md.

.PARAMETER ToTag
    Target release tag to restore files from. If omitted, shows an interactive picker.

.PARAMETER Message
    Optional rollback reason/summary.

.PARAMETER DryRun
    Preview the rollback without modifying files, committing, tagging, or pushing.

.PARAMETER SkipAudit
    Skip Invoke-StaticAudit checks.

.PARAMETER Yes
    Skip interactive confirmation prompt.
#>
[CmdletBinding()]
param(
    [string]$ToTag,
    [string]$Message,
    [switch]$DryRun,
    [switch]$SkipAudit,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"

$commonLib = Join-Path $PSScriptRoot "lib\release-common.ps1"
if (-not (Test-Path -LiteralPath $commonLib)) {
    throw "Required library not found: $commonLib"
}
. $commonLib

$ProtectedPaths = @(
    "scripts",
    ".githooks",
    ".agents",
    "brain",
    "CHANGELOG.md"
)

function Test-IsProtectedPath {
    param([string]$RelativePath)
    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        return $false
    }
    $norm = ($RelativePath -replace '\\', '/').TrimStart('/')
    foreach ($p in $ProtectedPaths) {
        if ($norm -ieq $p -or $norm.StartsWith("$p/", [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Test-IsSensitivePath {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath)) {
        return $false
    }
    $normalized = $FilePath -replace '\\', '/'
    $leaf = [System.IO.Path]::GetFileName($normalized)

    if ($leaf -ieq ".env.example") {
        return $false
    }
    if ($leaf -ieq ".env" -or $leaf -imatch '^\.env\.') {
        return $true
    }
    if ($leaf -imatch '\.(jks|keystore)$') {
        return $true
    }
    return $false
}

function Get-SelectableTags {
    $dateTagsRaw = & git tag -l "v*.*.*.*" --sort=-creatordate
    if ($LASTEXITCODE -ne 0) {
        $dateTagsRaw = @()
    }
    $dateTags = @()
    foreach ($t in $dateTagsRaw) {
        $trimmed = $t.Trim()
        if ($trimmed -and (Test-ReleaseTagFormat -Tag $trimmed)) {
            $dateTags += $trimmed
        }
    }

    $legacyRaw = & git tag -l "v*-stable" --sort=-creatordate
    if ($LASTEXITCODE -ne 0) {
        $legacyRaw = @()
    }
    $legacyTags = @()
    foreach ($t in $legacyRaw) {
        $trimmed = $t.Trim()
        if ($trimmed -and ($dateTags -notcontains $trimmed)) {
            $legacyTags += $trimmed
        }
    }

    return @($dateTags) + @($legacyTags)
}

$repoRoot = Get-RepoRoot
Push-Location -LiteralPath $repoRoot
try {
    Write-Host "=== Father-of-Main Forward Rollback ===" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "[DRY RUN] No files, commits, tags, or pushes will be performed." -ForegroundColor Yellow
    }

    $isClean = Test-CleanWorkingTree
    if (-not $isClean) {
        if ($DryRun) {
            Write-Host "WARNING: Working tree has uncommitted changes (allowed in -DryRun only)." -ForegroundColor Yellow
        } else {
            throw "Working tree is not clean. Commit or stash your changes before running rollback."
        }
    }

    $syncState = Assert-OnMainAndSynced -AllowOffline:$DryRun
    Write-Host ("Branch: {0} (ahead: {1}, behind: {2}, fetchOk: {3})" -f $syncState.Branch, $syncState.Ahead, $syncState.Behind, $syncState.FetchOk)

    if ([string]::IsNullOrWhiteSpace($ToTag)) {
        $tags = @(Get-SelectableTags)
        if ($tags.Count -eq 0) {
            throw "No release tags found to roll back to."
        }

        Write-Host ""
        Write-Host "Select a target tag to roll back to:" -ForegroundColor Cyan
        $maxShow = [Math]::Min($tags.Count, 25)
        for ($i = 0; $i -lt $maxShow; $i++) {
            $t = $tags[$i]
            $tagInfo = (& git log -1 --format="%cs  %h  %s" $t 2>$null | Out-String).Trim()
            $kind = if (Test-ReleaseTagFormat -Tag $t) { "release" } else { "legacy " }
            Write-Host ("  [{0,2}] ({1}) {2,-16} {3}" -f ($i + 1), $kind, $t, $tagInfo)
        }
        Write-Host ""

        $selection = (Read-Host "Enter number (1-$maxShow) or tag name").Trim()
        if ([string]::IsNullOrWhiteSpace($selection)) {
            throw "No tag selected."
        }
        $idx = 0
        if ([int]::TryParse($selection, [ref]$idx)) {
            if ($idx -lt 1 -or $idx -gt $maxShow) {
                throw "Selection '$selection' is out of range (1-$maxShow)."
            }
            $ToTag = $tags[$idx - 1]
        } else {
            $ToTag = $selection
        }
    } else {
        $ToTag = $ToTag.Trim()
    }

    & git rev-parse --verify "refs/tags/$ToTag" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Target tag '$ToTag' does not exist."
    }

    # Capture current version BEFORE restoring files
    $currentVersion = Get-AndroidVersion -RepoRoot $repoRoot
    $newVersionCode = [int]$currentVersion.VersionCode + 1
    $newTag = Get-NextReleaseTag
    $newVersionName = $newTag -replace '^v', ''

    $baseCommit = (& git rev-parse --short HEAD 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($baseCommit)) {
        throw "Failed to determine current HEAD commit SHA."
    }

    if ([string]::IsNullOrWhiteSpace($Message)) {
        if ($DryRun) {
            $Message = "Dry run rollback to $ToTag"
        } else {
            $inputMsg = (Read-Host "Enter rollback reason/summary (optional)").Trim()
            if ([string]::IsNullOrWhiteSpace($inputMsg)) {
                $Message = "Restored repository state from $ToTag"
            } else {
                $Message = $inputMsg
            }
        }
    } else {
        $Message = $Message.Trim()
    }

    # Determine tracked files in HEAD vs target tag
    $headFilesRaw = & git ls-tree -r --name-only HEAD
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list files in HEAD."
    }
    $targetFilesRaw = & git ls-tree -r --name-only $ToTag
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list files in tag '$ToTag'."
    }

    $targetSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($tf in $targetFilesRaw) {
        if (-not [string]::IsNullOrWhiteSpace($tf)) {
            [void]$targetSet.Add($tf.Trim())
        }
    }

    $filesToRemove = @()
    foreach ($hf in $headFilesRaw) {
        $trimmed = $hf.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if (Test-IsProtectedPath -RelativePath $trimmed) { continue }
        if (-not $targetSet.Contains($trimmed)) {
            $filesToRemove += $trimmed
        }
    }

    Write-Host ""
    Write-Host "Rollback Summary (Forward-Only):" -ForegroundColor Cyan
    Write-Host "  Target Tag     : $ToTag"
    Write-Host "  New Tag        : $newTag"
    Write-Host "  versionCode    : $($currentVersion.VersionCode) -> $newVersionCode"
    Write-Host "  versionName    : $($currentVersion.VersionName) -> $newVersionName"
    Write-Host "  Base Commit    : $baseCommit"
    Write-Host "  Summary        : $Message"
    Write-Host "  Protected Paths: $($ProtectedPaths -join ', ')"
    Write-Host "  Files to Remove: $($filesToRemove.Count) (tracked in HEAD, absent in $ToTag)"
    if ($filesToRemove.Count -gt 0) {
        $showCount = [Math]::Min($filesToRemove.Count, 15)
        for ($i = 0; $i -lt $showCount; $i++) {
            Write-Host "    - $($filesToRemove[$i])"
        }
        if ($filesToRemove.Count -gt $showCount) {
            Write-Host "    ... and $($filesToRemove.Count - $showCount) more"
        }
    }
    Write-Host ""

    if ($DryRun) {
        Write-Host "Planned commands:" -ForegroundColor Yellow
        Write-Host "  1. Remove $($filesToRemove.Count) non-protected file(s) not present in $ToTag"
        Write-Host "  2. git restore --source=$ToTag --worktree --staged -- ."
        Write-Host "  3. Restore protected paths from HEAD: $($ProtectedPaths -join ', ')"
        Write-Host "  4. Set-AndroidVersion (versionCode=$newVersionCode, versionName=$newVersionName)"
        Write-Host "  5. Update-VersionJson & Update-ServiceWorkerVersion & Prepend-ChangelogEntry (-Type Rollback -RolledBackTo $ToTag)"
        if (-not $SkipAudit) {
            Write-Host "  6. Invoke-StaticAudit"
        }
        Write-Host "  7. git commit -m `"[$newTag] Rollback to ${ToTag}: $Message`""
        Write-Host "  8. git tag -a $newTag -m `"Rollback to ${ToTag} ($newTag): $Message`""
        Write-Host "  9. git push origin main $newTag"
        Write-Host ""
        Write-Host "[DRY RUN] Complete. No changes were made." -ForegroundColor Green
        exit 0
    }

    $confirmed = Confirm-Action -Prompt "Proceed with forward rollback to $ToTag as new release $newTag?" -Yes:$Yes
    if (-not $confirmed) {
        Write-Host "Rollback cancelled." -ForegroundColor Yellow
        exit 0
    }

    Write-Host "Removing non-protected files absent in $ToTag..." -ForegroundColor Cyan
    foreach ($relPath in $filesToRemove) {
        & git rm --quiet --force -- $relPath 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $fullPath = Join-Path $repoRoot ($relPath -replace '/', '\')
            if (Test-Path -LiteralPath $fullPath) {
                Remove-Item -LiteralPath $fullPath -Force
            }
        }
    }

    Write-Host "Restoring tracked files from $ToTag..." -ForegroundColor Cyan
    & git restore --source=$ToTag --worktree --staged -- .
    if ($LASTEXITCODE -ne 0) {
        throw "git restore from '$ToTag' failed with exit code $LASTEXITCODE."
    }

    Write-Host "Preserving protected paths from HEAD..." -ForegroundColor Cyan
    foreach ($pp in $ProtectedPaths) {
        $inHead = & git ls-tree -r --name-only HEAD -- $pp
        if ($inHead) {
            & git restore --source=HEAD --worktree --staged -- $pp
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to restore protected path '$pp' from HEAD."
            }
        }
    }

    Write-Host "Applying forward release metadata..." -ForegroundColor Cyan
    Set-AndroidVersion -RepoRoot $repoRoot -VersionCode $newVersionCode -VersionName $newVersionName
    $swUpdated = Update-ServiceWorkerVersion -RepoRoot $repoRoot -Tag $newTag
    if ($swUpdated) {
        Write-Host "  Updated sw.js version."
    }
    Update-VersionJson -RepoRoot $repoRoot -Tag $newTag -Summary "Rollback to ${ToTag}: $Message" -Commit $baseCommit -VersionCode $newVersionCode -VersionName $newVersionName -Branch "main"
    Prepend-ChangelogEntry -RepoRoot $repoRoot -Tag $newTag -Summary $Message -VersionCode $newVersionCode -VersionName $newVersionName -Commit $baseCommit -Type "Rollback" -RolledBackTo $ToTag

    if (-not $SkipAudit) {
        Write-Host "Running static audit..." -ForegroundColor Cyan
        Invoke-StaticAudit -RepoRoot $repoRoot
        Write-Host "Static audit passed." -ForegroundColor Green
    } else {
        Write-Host "Skipping static audit (-SkipAudit)." -ForegroundColor Yellow
    }

    # Stage all restored/updated tracked changes without touching untracked files
    & git add -u
    if ($LASTEXITCODE -ne 0) {
        throw "git add -u failed with exit code $LASTEXITCODE."
    }
    # Ensure metadata files are staged even if somehow newly created
    foreach ($metaFile in @("version.json", "app/build.gradle.kts", "CHANGELOG.md")) {
        if (Test-Path -LiteralPath (Join-Path $repoRoot $metaFile)) {
            & git add -- $metaFile
        }
    }

    $stagedFiles = & git diff --cached --name-only
    $sensitiveFound = @()
    foreach ($f in $stagedFiles) {
        if (Test-IsSensitivePath -FilePath $f) {
            $sensitiveFound += $f
        }
    }
    if ($sensitiveFound.Count -gt 0) {
        & git reset HEAD -- $sensitiveFound 2>$null | Out-Null
        throw "Rollback aborted due to staged sensitive files: $($sensitiveFound -join ', ')"
    }

    $commitMsg = "[$newTag] Rollback to ${ToTag}: $Message"
    Write-Host "Committing: $commitMsg" -ForegroundColor Cyan
    & git commit -m $commitMsg
    if ($LASTEXITCODE -ne 0) {
        throw "git commit failed with exit code $LASTEXITCODE."
    }

    $tagMsg = "Rollback to ${ToTag} ($newTag): $Message"
    Write-Host "Creating annotated tag: $newTag" -ForegroundColor Cyan
    & git tag -a $newTag -m $tagMsg
    if ($LASTEXITCODE -ne 0) {
        throw "git tag failed with exit code $LASTEXITCODE."
    }

    Write-Host "Pushing main and $newTag to origin..." -ForegroundColor Cyan
    & git push origin main $newTag
    if ($LASTEXITCODE -ne 0) {
        throw "git push origin main $newTag failed with exit code $LASTEXITCODE."
    }

    Write-Host ""
    Write-Host "Forward rollback to $ToTag completed as $newTag and pushed successfully!" -ForegroundColor Green
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    Pop-Location
}
