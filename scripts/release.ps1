<#
.SYNOPSIS
    Creates and pushes a Father-of-Main release for ZevBlock.

.DESCRIPTION
    Validates branch/sync state, runs static audit checks, bumps Android version
    metadata, updates version.json, CHANGELOG.md (and sw.js if present), commits,
    creates an annotated vYYYY.MM.DD.N tag, and pushes main + tag to origin.

.PARAMETER Message
    Short release summary used in commit message, tag annotation, version.json,
    and CHANGELOG.md.

.PARAMETER DryRun
    Preview the release without modifying files, committing, tagging, or pushing.

.PARAMETER SkipAudit
    Skip Invoke-StaticAudit checks.

.PARAMETER Yes
    Skip interactive confirmation prompt.
#>
[CmdletBinding()]
param(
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

$repoRoot = Get-RepoRoot
Push-Location -LiteralPath $repoRoot
try {
    Write-Host "=== Father-of-Main Release ===" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "[DRY RUN] No files, commits, tags, or pushes will be performed." -ForegroundColor Yellow
    }

    $syncState = Assert-OnMainAndSynced -AllowOffline:$DryRun
    Write-Host ("Branch: {0} (ahead: {1}, behind: {2}, fetchOk: {3})" -f $syncState.Branch, $syncState.Ahead, $syncState.Behind, $syncState.FetchOk)

    if ([string]::IsNullOrWhiteSpace($Message)) {
        if ($DryRun) {
            $Message = "Dry run release"
            Write-Host "No -Message provided in -DryRun mode; using default: '$Message'" -ForegroundColor Yellow
        } else {
            $Message = (Read-Host "Enter release summary").Trim()
            if ([string]::IsNullOrWhiteSpace($Message)) {
                throw "Release summary cannot be empty."
            }
        }
    } else {
        $Message = $Message.Trim()
    }

    if (-not $SkipAudit) {
        Write-Host "Running static audit..." -ForegroundColor Cyan
        Invoke-StaticAudit -RepoRoot $repoRoot
        Write-Host "Static audit passed." -ForegroundColor Green
    } else {
        Write-Host "Skipping static audit (-SkipAudit)." -ForegroundColor Yellow
    }

    $nextTag = Get-NextReleaseTag
    if (-not (Test-ReleaseTagFormat -Tag $nextTag)) {
        throw "Generated tag '$nextTag' does not match expected format vYYYY.MM.DD.N."
    }

    $currentVersion = Get-AndroidVersion -RepoRoot $repoRoot
    $newVersionCode = [int]$currentVersion.VersionCode + 1
    $newVersionName = $nextTag -replace '^v', ''

    $baseCommit = (& git rev-parse --short HEAD 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($baseCommit)) {
        throw "Failed to determine current HEAD commit SHA."
    }

    $swPath = Join-Path $repoRoot "sw.js"
    $affectedFiles = @("version.json", "app/build.gradle.kts", "CHANGELOG.md")
    if (Test-Path -LiteralPath $swPath) {
        $affectedFiles += "sw.js"
    }

    Write-Host ""
    Write-Host "Release Summary:" -ForegroundColor Cyan
    Write-Host "  Tag           : $nextTag"
    Write-Host "  versionCode   : $($currentVersion.VersionCode) -> $newVersionCode"
    Write-Host "  versionName   : $($currentVersion.VersionName) -> $newVersionName"
    Write-Host "  Summary       : $Message"
    Write-Host "  Base Commit   : $baseCommit"
    Write-Host "  Affected Files: $($affectedFiles -join ', ')"
    Write-Host ""

    if ($DryRun) {
        Write-Host "Planned commands:" -ForegroundColor Yellow
        Write-Host "  1. Update app/build.gradle.kts (versionCode=$newVersionCode, versionName=$newVersionName)"
        if (Test-Path -LiteralPath $swPath) {
            Write-Host "  2. Update sw.js version to $nextTag"
        }
        Write-Host "  3. Update version.json (tag=$nextTag, commit=$baseCommit)"
        Write-Host "  4. Prepend CHANGELOG.md entry for $nextTag"
        Write-Host "  5. git add -A"
        Write-Host "  6. Verify no sensitive files staged (.env, *.jks, *.keystore)"
        Write-Host "  7. git commit -m `"[$nextTag] $Message`""
        Write-Host "  8. git tag -a $nextTag -m `"Release ${nextTag}: $Message`""
        Write-Host "  9. git push origin main $nextTag"
        Write-Host ""
        Write-Host "[DRY RUN] Complete. No changes were made." -ForegroundColor Green
        exit 0
    }

    $confirmed = Confirm-Action -Prompt "Proceed with release $nextTag and push to origin/main?" -Yes:$Yes
    if (-not $confirmed) {
        Write-Host "Release cancelled." -ForegroundColor Yellow
        exit 0
    }

    Write-Host "Updating release metadata..." -ForegroundColor Cyan
    Set-AndroidVersion -RepoRoot $repoRoot -VersionCode $newVersionCode -VersionName $newVersionName
    $swUpdated = Update-ServiceWorkerVersion -RepoRoot $repoRoot -Tag $nextTag
    if ($swUpdated) {
        Write-Host "  Updated sw.js version."
    }
    Update-VersionJson -RepoRoot $repoRoot -Tag $nextTag -Summary $Message -Commit $baseCommit -VersionCode $newVersionCode -VersionName $newVersionName -Branch "main"
    Prepend-ChangelogEntry -RepoRoot $repoRoot -Tag $nextTag -Summary $Message -VersionCode $newVersionCode -VersionName $newVersionName -Commit $baseCommit -Type "Release"

    Write-Host "Staging changes..." -ForegroundColor Cyan
    & git add -A
    if ($LASTEXITCODE -ne 0) {
        throw "git add -A failed with exit code $LASTEXITCODE."
    }

    $stagedFiles = & git diff --cached --name-only
    if ($LASTEXITCODE -ne 0) {
        throw "git diff --cached --name-only failed with exit code $LASTEXITCODE."
    }

    $sensitiveFound = @()
    foreach ($f in $stagedFiles) {
        if (Test-IsSensitivePath -FilePath $f) {
            $sensitiveFound += $f
        }
    }
    if ($sensitiveFound.Count -gt 0) {
        Write-Host "ERROR: Sensitive files detected in staging area!" -ForegroundColor Red
        foreach ($sf in $sensitiveFound) {
            Write-Host "  - $sf" -ForegroundColor Red
        }
        & git reset HEAD -- $sensitiveFound 2>$null | Out-Null
        throw "Release aborted due to staged sensitive files: $($sensitiveFound -join ', ')"
    }

    $commitMsg = "[$nextTag] $Message"
    Write-Host "Committing: $commitMsg" -ForegroundColor Cyan
    & git commit -m $commitMsg
    if ($LASTEXITCODE -ne 0) {
        throw "git commit failed with exit code $LASTEXITCODE."
    }

    $tagMsg = "Release ${nextTag}: $Message"
    Write-Host "Creating annotated tag: $nextTag" -ForegroundColor Cyan
    & git tag -a $nextTag -m $tagMsg
    if ($LASTEXITCODE -ne 0) {
        throw "git tag failed with exit code $LASTEXITCODE."
    }

    Write-Host "Pushing main and $nextTag to origin..." -ForegroundColor Cyan
    & git push origin main $nextTag
    if ($LASTEXITCODE -ne 0) {
        throw "git push origin main $nextTag failed with exit code $LASTEXITCODE."
    }

    Write-Host ""
    Write-Host "Release $nextTag completed and pushed successfully!" -ForegroundColor Green
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    Pop-Location
}
