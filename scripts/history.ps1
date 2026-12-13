<#
.SYNOPSIS
    Inspects release history, compares tags, and checks live version.json.

.DESCRIPTION
    Default mode lists numbered vYYYY.MM.DD.N release tags newest-first.
    Use -All to include legacy v*-stable tags.
    Use -Tag <t> for tag details, or -Tag <t1> -CompareWith <t2> for diffs.
    Use -CheckLive to compare remote version.json with local state and HEAD.
#>
[CmdletBinding()]
param(
    [string]$Tag,
    [string]$CompareWith,
    [switch]$CheckLive,
    [string]$LiveUrl = "https://raw.githubusercontent.com/zevbuild/zevblock/main/version.json",
    [switch]$All,
    [int]$Limit = 20
)

$ErrorActionPreference = "Stop"

$commonLib = Join-Path $PSScriptRoot "lib\release-common.ps1"
if (-not (Test-Path -LiteralPath $commonLib)) {
    throw "Required library not found: $commonLib"
}
. $commonLib

$repoRoot = Get-RepoRoot
Push-Location -LiteralPath $repoRoot
try {
    if ($CheckLive) {
        Write-Host "=== Live Version Check ===" -ForegroundColor Cyan
        Write-Host "URL: $LiveUrl"
        Write-Host ""

        $live = $null
        try {
            $resp = Invoke-RestMethod -Uri $LiveUrl -Method Get -TimeoutSec 15
            if ($resp -is [string]) {
                $live = $resp | ConvertFrom-Json
            } else {
                $live = $resp
            }
        } catch {
            try {
                $web = Invoke-WebRequest -Uri $LiveUrl -UseBasicParsing -TimeoutSec 15
                $live = $web.Content | ConvertFrom-Json
            } catch {
                throw "Failed to fetch live version.json from ${LiveUrl}: $($_.Exception.Message)"
            }
        }

        Write-Host "Live version.json:" -ForegroundColor Green
        Write-Host "  tag        : $($live.tag)"
        Write-Host "  versionName: $($live.versionName)"
        Write-Host "  versionCode: $($live.versionCode)"
        Write-Host "  commit     : $($live.commit)"
        Write-Host "  releasedAt : $($live.releasedAt)"
        Write-Host "  summary    : $($live.summary)"
        Write-Host ""

        $localVersionPath = Join-Path $repoRoot "version.json"
        $headCommit = (& git rev-parse --short HEAD 2>$null | Out-String).Trim()
        Write-Host "Local HEAD: $headCommit" -ForegroundColor Cyan

        if (Test-Path -LiteralPath $localVersionPath) {
            $local = Get-Content -LiteralPath $localVersionPath -Raw -Encoding UTF8 | ConvertFrom-Json
            Write-Host "Local version.json:" -ForegroundColor Cyan
            Write-Host "  tag        : $($local.tag)"
            Write-Host "  versionName: $($local.versionName)"
            Write-Host "  versionCode: $($local.versionCode)"
            Write-Host "  commit     : $($local.commit)"
            Write-Host "  releasedAt : $($local.releasedAt)"
            Write-Host "  summary    : $($local.summary)"
            Write-Host ""

            if ($live.tag -eq $local.tag -and $live.commit -eq $local.commit) {
                Write-Host "Status: Live and local version.json MATCH ($($live.tag))." -ForegroundColor Green
            } else {
                Write-Host "Status: DIFFERS between live ($($live.tag) @ $($live.commit)) and local ($($local.tag) @ $($local.commit))." -ForegroundColor Yellow
            }
        } else {
            Write-Host "Local version.json not found." -ForegroundColor Yellow
        }
        exit 0
    }

    if (-not [string]::IsNullOrWhiteSpace($Tag) -and -not [string]::IsNullOrWhiteSpace($CompareWith)) {
        & git rev-parse --verify "refs/tags/$Tag" 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Tag '$Tag' not found." }
        & git rev-parse --verify "refs/tags/$CompareWith" 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Tag '$CompareWith' not found." }

        Write-Host "=== Comparing $CompareWith .. $Tag ===" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "Commits:" -ForegroundColor Yellow
        & git log --oneline "$CompareWith..$Tag"
        Write-Host ""
        Write-Host "Diff stat:" -ForegroundColor Yellow
        & git diff --stat "$CompareWith..$Tag"
        exit 0
    }

    if (-not [string]::IsNullOrWhiteSpace($Tag)) {
        & git rev-parse --verify "refs/tags/$Tag" 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Tag '$Tag' not found." }

        Write-Host "=== Tag Details: $Tag ===" -ForegroundColor Cyan
        $objType = (& git cat-file -t "refs/tags/$Tag" 2>$null | Out-String).Trim()
        Write-Host "Type: $objType"
        Write-Host ""

        if ($objType -eq "tag") {
            Write-Host "Annotation:" -ForegroundColor Yellow
            & git tag -n99 -l $Tag
            Write-Host ""
        }

        Write-Host "Commit summary:" -ForegroundColor Yellow
        & git show --stat $Tag
        Write-Host ""

        $verJsonAtTag = & git show "${Tag}:version.json" 2>$null
        if ($LASTEXITCODE -eq 0 -and $verJsonAtTag) {
            Write-Host "version.json at ${Tag}:" -ForegroundColor Yellow
            Write-Host ($verJsonAtTag -join "`n")
        } else {
            Write-Host "version.json: (not present at $Tag)" -ForegroundColor DarkGray
        }
        exit 0
    }

    # Default mode: list tags newest-first
    Write-Host "=== Release History ===" -ForegroundColor Cyan
    $allTagsRaw = & git tag --sort=-creatordate --format="%(refname:short)|%(creatordate:short)|%(objectname:short)|%(contents:subject)"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list git tags."
    }

    $entries = @()
    foreach ($line in $allTagsRaw) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line -split '\|', 4
        if ($parts.Count -lt 4) { continue }
        $tagName = $parts[0].Trim()
        $isRelease = Test-ReleaseTagFormat -Tag $tagName
        $isLegacy = $tagName -match '^v.+-stable$' -or $tagName -match '^v\d+(\.\d+)?$'

        if ($isRelease -or ($All -and $isLegacy)) {
            $commitShort = (& git rev-parse --short "${tagName}^{commit}" 2>$null | Out-String).Trim()
            if ([string]::IsNullOrWhiteSpace($commitShort)) {
                $commitShort = $parts[2].Trim()
            }
            $entries += [PSCustomObject]@{
                Tag     = $tagName
                Date    = $parts[1].Trim()
                Commit  = $commitShort
                Subject = $parts[3].Trim()
                Kind    = if ($isRelease) { "release" } else { "legacy" }
            }
        }
    }

    if ($entries.Count -eq 0) {
        if (-not $All) {
            Write-Host "No vYYYY.MM.DD.N release tags found yet. Run with -All to include legacy tags." -ForegroundColor Yellow
        } else {
            Write-Host "No matching tags found." -ForegroundColor Yellow
        }
        exit 0
    }

    $showCount = if ($Limit -gt 0) { [Math]::Min($entries.Count, $Limit) } else { $entries.Count }
    for ($i = 0; $i -lt $showCount; $i++) {
        $e = $entries[$i]
        Write-Host ("  {0,2}. {1,-16} {2,-10} {3,-8} [{4}] {5}" -f ($i + 1), $e.Tag, $e.Date, $e.Commit, $e.Kind, $e.Subject)
    }

    if ($entries.Count -gt $showCount) {
        Write-Host ""
        Write-Host "Showing $showCount of $($entries.Count) tags. Use -Limit to show more." -ForegroundColor DarkGray
    }
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    Pop-Location
}
