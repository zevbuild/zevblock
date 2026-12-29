<#
.SYNOPSIS
    Creates a safe, verified weekly backup of the ZevBlock repository outside the repo root.

.DESCRIPTION
    Generates:
      1. Full Git bundle (--all refs & tags), verified with `git bundle verify`
      2. Clean tracked HEAD snapshot zip (`git archive`), excluding .git/ and untracked secrets (.env, keystores)
      3. Optional validated UTF-8 JSON data export copy with top-level key/array counts
      4. backup-manifest.txt (UTF-8 without BOM) with metadata, sizes, SHA256 checksums, and offsite checklist

    Enforces retention by keeping only the latest KeepCount strictly date-named folders
    (YYYY-MM-DD or YYYY-MM-DD_HHMMSS). Unrelated folders are never touched.

.PARAMETER BackupRoot
    Destination folder outside the repository root. Defaults to sibling folder `..\zevblock-backups`.

.PARAMETER KeepCount
    Number of latest weekly date-named backup folders to retain (default: 8, minimum: 1).

.PARAMETER DataJson
    Optional path to a UTF-8 JSON database/data export file to validate, summarize, and include.

.PARAMETER DryRun
    Preview all actions (including validation, artifacts, and retention pruning) without creating or deleting files.

.EXAMPLE
    .\scripts\backup.cmd -DryRun

.EXAMPLE
    .\scripts\backup.cmd

.EXAMPLE
    .\scripts\backup.cmd -DataJson "C:\path\to\export.json" -KeepCount 8
#>
[CmdletBinding()]
param(
    [string]$BackupRoot = '',

    [ValidateRange(1, [int]::MaxValue)]
    [int]$KeepCount = 8,

    [string]$DataJson = '',

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$commonLib = Join-Path $PSScriptRoot 'lib\release-common.ps1'
if (-not (Test-Path -LiteralPath $commonLib)) {
    throw "Required library not found: $commonLib"
}
. $commonLib

function Get-NormalizedFullPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$BasePath
    )

    $candidate = if ([System.IO.Path]::IsPathRooted($Path)) {
        $Path
    } else {
        Join-Path $BasePath $Path
    }

    $full = [System.IO.Path]::GetFullPath($candidate)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) {
        $full = $full.TrimEnd('\', '/')
    }
    return $full
}

function Format-FileSize {
    param(
        [Parameter(Mandatory = $true)]
        [long]$Bytes
    )

    if ($Bytes -ge 1GB) {
        return ('{0:N2} GB ({1:N0} bytes)' -f ($Bytes / 1GB), $Bytes)
    }
    if ($Bytes -ge 1MB) {
        return ('{0:N2} MB ({1:N0} bytes)' -f ($Bytes / 1MB), $Bytes)
    }
    if ($Bytes -ge 1KB) {
        return ('{0:N2} KB ({1:N0} bytes)' -f ($Bytes / 1KB), $Bytes)
    }
    return ('{0:N0} bytes' -f $Bytes)
}

function Parse-BackupFolderDate {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FolderName
    )

    if ($FolderName -notmatch '^\d{4}-\d{2}-\d{2}(?:_\d{6})?$') {
        return $null
    }

    $format = if ($FolderName.Contains('_')) { 'yyyy-MM-dd_HHmmss' } else { 'yyyy-MM-dd' }
    $parsed = [datetime]::MinValue
    $ok = [datetime]::TryParseExact(
        $FolderName,
        $format,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::None,
        [ref]$parsed
    )
    if (-not $ok) {
        return $null
    }
    return $parsed
}

function Read-AndValidateDataJson {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResolvedPath
    )

    if (-not (Test-Path -LiteralPath $ResolvedPath -PathType Leaf)) {
        throw "Data JSON file not found: $ResolvedPath"
    }

    $fileInfo = Get-Item -LiteralPath $ResolvedPath
    $bytes = [System.IO.File]::ReadAllBytes($ResolvedPath)
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    try {
        $text = $strictUtf8.GetString($bytes)
    } catch {
        throw "Data JSON file is not valid UTF-8 ($ResolvedPath): $($_.Exception.Message)"
    }

    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) {
        $text = $text.Substring(1)
    }

    try {
        $parsed = $text | ConvertFrom-Json
    } catch {
        throw "Data JSON file failed JSON parsing ($ResolvedPath): $($_.Exception.Message)"
    }

    $summaryLines = New-Object System.Collections.Generic.List[string]
    if ($null -eq $parsed) {
        $summaryLines.Add('Root type: null')
    } elseif ($parsed -is [System.Array]) {
        $summaryLines.Add("Root type: array ($($parsed.Count) item(s))")
    } elseif ($parsed -is [System.Management.Automation.PSCustomObject]) {
        $props = @($parsed.PSObject.Properties)
        $summaryLines.Add("Root type: object ($($props.Count) top-level key(s))")
        foreach ($prop in $props) {
            $val = $prop.Value
            if ($null -eq $val) {
                $detail = 'null'
            } elseif ($val -is [System.Array]) {
                $detail = "array ($($val.Count) item(s))"
            } elseif ($val -is [System.Management.Automation.PSCustomObject]) {
                $subProps = @($val.PSObject.Properties)
                $detail = "object ($($subProps.Count) key(s))"
            } else {
                $detail = $val.GetType().Name.ToLowerInvariant()
            }
            $summaryLines.Add("  - $($prop.Name): $detail")
        }
    } else {
        $summaryLines.Add("Root type: $($parsed.GetType().Name.ToLowerInvariant())")
    }

    return [PSCustomObject]@{
        SourcePath   = $ResolvedPath
        LeafName     = $fileInfo.Name
        SizeBytes    = [long]$fileInfo.Length
        SummaryLines = @($summaryLines.ToArray())
    }
}

function Get-RepoVersionInfo {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $versionJsonSummary = 'Not found'
    $versionJsonPath = Join-Path $RepoRoot 'version.json'
    if (Test-Path -LiteralPath $versionJsonPath -PathType Leaf) {
        try {
            $raw = [System.IO.File]::ReadAllText($versionJsonPath, [System.Text.Encoding]::UTF8)
            if ($raw.Length -gt 0 -and $raw[0] -eq [char]0xFEFF) {
                $raw = $raw.Substring(1)
            }
            $vj = $raw | ConvertFrom-Json
            $parts = New-Object System.Collections.Generic.List[string]
            foreach ($k in @('tag', 'versionName', 'versionCode', 'releasedAt')) {
                $prop = $vj.PSObject.Properties[$k]
                if ($null -ne $prop -and -not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                    $parts.Add("$k=$($prop.Value)")
                }
            }
            if ($parts.Count -gt 0) {
                $versionJsonSummary = $parts -join ', '
            } else {
                $versionJsonSummary = 'Present (no standard version fields found)'
            }
        } catch {
            $versionJsonSummary = "Present (failed to parse: $($_.Exception.Message))"
        }
    }

    $latestTag = 'None'
    $descRes = Invoke-GitCaptured -Arguments @('-C', $RepoRoot, 'describe', '--tags', '--abbrev=0')
    if ($descRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($descRes.Text)) {
        $latestTag = $descRes.Text
    } else {
        $tagRes = Invoke-GitCaptured -Arguments @('-C', $RepoRoot, 'tag', '--sort=-creatordate')
        if ($tagRes.ExitCode -eq 0 -and $tagRes.Output.Count -gt 0) {
            $firstTag = ([string]$tagRes.Output[0]).Trim()
            if (-not [string]::IsNullOrWhiteSpace($firstTag)) {
                $latestTag = "$firstTag (latest by creatordate; not ancestor of HEAD)"
            }
        }
    }

    return [PSCustomObject]@{
        VersionJson = $versionJsonSummary
        LatestTag   = $latestTag
    }
}

function Get-RetentionPlan {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupRootPath,

        [Parameter(Mandatory = $true)]
        [int]$Keep,

        [string]$SimulatedFolderName = ''
    )

    $dated = New-Object System.Collections.Generic.List[object]
    $unrelated = New-Object System.Collections.Generic.List[string]

    if (Test-Path -LiteralPath $BackupRootPath -PathType Container) {
        $dirs = @(Get-ChildItem -LiteralPath $BackupRootPath -Directory)
        foreach ($dir in $dirs) {
            $parsedDate = Parse-BackupFolderDate -FolderName $dir.Name
            if ($null -eq $parsedDate) {
                $unrelated.Add($dir.Name)
            } else {
                $dated.Add([PSCustomObject]@{
                    Name      = $dir.Name
                    FullPath  = $dir.FullName
                    Date      = $parsedDate
                    IsPlanned = $false
                })
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($SimulatedFolderName)) {
        $alreadyPresent = $false
        foreach ($entry in $dated) {
            if ([string]::Equals($entry.Name, $SimulatedFolderName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }
        if (-not $alreadyPresent) {
            $simDate = Parse-BackupFolderDate -FolderName $SimulatedFolderName
            if ($null -ne $simDate) {
                $dated.Add([PSCustomObject]@{
                    Name      = $SimulatedFolderName
                    FullPath  = (Join-Path $BackupRootPath $SimulatedFolderName)
                    Date      = $simDate
                    IsPlanned = $true
                })
            }
        }
    }

    $sorted = @($dated | Sort-Object -Property @{ Expression = { $_.Date }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $true })
    $toKeep = @()
    $toPrune = @()

    if ($sorted.Count -le $Keep) {
        $toKeep = $sorted
    } else {
        $toKeep = @($sorted | Select-Object -First $Keep)
        $toPrune = @($sorted | Select-Object -Skip $Keep)
    }

    return [PSCustomObject]@{
        Keep      = @($toKeep)
        Prune     = @($toPrune)
        Unrelated = @($unrelated.ToArray())
    }
}

$callerCwd = (Get-Location -PSProvider FileSystem).ProviderPath
$projectName = 'ZevBlock'

try {
    # 1. Resolve repository root
    $repoRoot = Get-RepoRoot
    $repoRootNorm = Get-NormalizedFullPath -Path $repoRoot -BasePath $callerCwd
    $projectSlug = [System.IO.Path]::GetFileName($repoRootNorm).ToLowerInvariant()
    $parentDir = Split-Path -Parent $repoRootNorm
    if ([string]::IsNullOrWhiteSpace($parentDir)) {
        throw "Could not determine parent directory of repository root: $repoRootNorm"
    }

    # 2. Resolve backup root and enforce outside-repo safety guard
    $defaultBackupRoot = Join-Path $parentDir "$projectSlug-backups"
    $rawBackupRoot = if ([string]::IsNullOrWhiteSpace($BackupRoot)) { $defaultBackupRoot } else { $BackupRoot }
    $resolvedBackupRoot = Get-NormalizedFullPath -Path $rawBackupRoot -BasePath $callerCwd

    $repoRootPrefix = if ($repoRootNorm.EndsWith('\')) { $repoRootNorm } else { "$repoRootNorm\" }
    if (
        [string]::Equals($resolvedBackupRoot, $repoRootNorm, [System.StringComparison]::OrdinalIgnoreCase) -or
        $resolvedBackupRoot.StartsWith($repoRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)
    ) {
        throw "Safety guard refused: backup root '$resolvedBackupRoot' is inside or equal to repository root '$repoRootNorm'. Choose a directory outside the repository."
    }

    # 3. Validate optional -DataJson BEFORE touching disk
    $dataJsonInfo = $null
    if (-not [string]::IsNullOrWhiteSpace($DataJson)) {
        $resolvedDataJson = Get-NormalizedFullPath -Path $DataJson -BasePath $callerCwd
        $dataJsonInfo = Read-AndValidateDataJson -ResolvedPath $resolvedDataJson
    }

    # 4. Collect Git state
    $headCheck = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'rev-parse', '--verify', 'HEAD')
    if ($headCheck.ExitCode -ne 0) {
        throw "Repository has no valid HEAD commit to back up: $($headCheck.Text)"
    }

    $headFullRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'rev-parse', 'HEAD')
    if ($headFullRes.ExitCode -ne 0) {
        throw "Failed to read full HEAD SHA: $($headFullRes.Text)"
    }
    $headFull = $headFullRes.Text

    $headShortRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'rev-parse', '--short', 'HEAD')
    if ($headShortRes.ExitCode -ne 0) {
        throw "Failed to read short HEAD SHA: $($headShortRes.Text)"
    }
    $headShort = $headShortRes.Text

    $branchRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'symbolic-ref', '--short', '-q', 'HEAD')
    $branch = if ($branchRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($branchRes.Text)) {
        $branchRes.Text
    } else {
        'HEAD (detached)'
    }

    $statusRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'status', '--porcelain')
    if ($statusRes.ExitCode -ne 0) {
        throw "Failed to inspect git status: $($statusRes.Text)"
    }
    $dirtyLines = @($statusRes.Output | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $dirtyCount = $dirtyLines.Count

    $versionInfo = Get-RepoVersionInfo -RepoRoot $repoRootNorm

    # 5. Compute dated folder and artifact names
    $nowLocal = Get-Date
    $nowUtc = $nowLocal.ToUniversalTime()
    $stamp = $nowLocal.ToString('yyyy-MM-dd')
    $backupDir = Join-Path $resolvedBackupRoot $stamp
    if (Test-Path -LiteralPath $backupDir) {
        $stamp = $nowLocal.ToString('yyyy-MM-dd_HHmmss')
        $backupDir = Join-Path $resolvedBackupRoot $stamp
    }

    $bundleName = "$projectSlug-$stamp.bundle"
    $zipName = "$projectSlug-$stamp-head.zip"
    $manifestName = 'backup-manifest.txt'

    $bundlePath = Join-Path $backupDir $bundleName
    $zipPath = Join-Path $backupDir $zipName
    $manifestPath = Join-Path $backupDir $manifestName

    $dataJsonDestName = ''
    $dataJsonDestPath = ''
    if ($null -ne $dataJsonInfo) {
        $dataJsonDestName = $dataJsonInfo.LeafName
        $reservedNames = @($bundleName, $zipName, $manifestName)
        foreach ($reserved in $reservedNames) {
            if ([string]::Equals($dataJsonDestName, $reserved, [System.StringComparison]::OrdinalIgnoreCase)) {
                $dataJsonDestName = "data-$dataJsonDestName"
                break
            }
        }
        $dataJsonDestPath = Join-Path $backupDir $dataJsonDestName
    }

    # 6. Print header and uncommitted-changes warning
    Write-Host "=== $projectName Weekly Backup ===" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host 'Mode        : DRY RUN (no files will be created or deleted)' -ForegroundColor Yellow
    } else {
        Write-Host 'Mode        : LIVE' -ForegroundColor Green
    }
    Write-Host "Source Repo : $repoRootNorm"
    Write-Host "Branch      : $branch"
    Write-Host "HEAD Commit : $headShort ($headFull)"
    Write-Host "Version     : $($versionInfo.VersionJson)"
    Write-Host "Latest Tag  : $($versionInfo.LatestTag)"
    Write-Host "Backup Root : $resolvedBackupRoot"
    Write-Host "Target Dir  : $backupDir"
    Write-Host "Keep Count  : $KeepCount"
    Write-Host ''

    if ($dirtyCount -gt 0) {
        Write-Warning "Working tree has $dirtyCount uncommitted/untracked item(s). 'git bundle' and 'git archive' capture committed HEAD only; commit or stash important edits first."
        Write-Host ''
    } else {
        Write-Host 'Working Tree: Clean (all tracked changes committed).' -ForegroundColor Green
    }

    if ($null -ne $dataJsonInfo) {
        Write-Host "Data JSON   : VALID UTF-8 ($($dataJsonInfo.SourcePath), $(Format-FileSize -Bytes $dataJsonInfo.SizeBytes))" -ForegroundColor Green
        foreach ($line in $dataJsonInfo.SummaryLines) {
            Write-Host "              $line"
        }
    } else {
        Write-Host 'Data JSON   : None provided.' -ForegroundColor DarkGray
    }
    Write-Host ''

    # 7. Dry-run preview
    if ($DryRun) {
        Write-Host 'Planned artifacts:' -ForegroundColor Yellow
        Write-Host "  - $bundlePath (git bundle create --all + git bundle verify)"
        Write-Host "  - $zipPath (git archive --format=zip HEAD)"
        if ($null -ne $dataJsonInfo) {
            Write-Host "  - $dataJsonDestPath (copy of validated UTF-8 JSON export)"
        }
        Write-Host "  - $manifestPath (UTF-8 no BOM manifest with SHA256 checksums)"
        Write-Host ''

        $plan = Get-RetentionPlan -BackupRootPath $resolvedBackupRoot -Keep $KeepCount -SimulatedFolderName $stamp
        $planKeep = @($plan.Keep)
        $planPrune = @($plan.Prune)
        $planUnrelated = @($plan.Unrelated)
        Write-Host "Retention preview (keep latest $KeepCount date-named folder(s)):" -ForegroundColor Yellow
        Write-Host "  Would keep  : $($planKeep.Count) folder(s)"
        foreach ($k in $planKeep) {
            $tag = if ($k.IsPlanned) { ' [planned]' } else { '' }
            Write-Host "    - $($k.Name)$tag"
        }
        if ($planPrune.Count -gt 0) {
            Write-Host "  Would prune : $($planPrune.Count) folder(s)" -ForegroundColor Yellow
            foreach ($p in $planPrune) {
                Write-Host "    - $($p.Name)"
            }
        } else {
            Write-Host '  Would prune : 0 folder(s)'
        }
        if ($planUnrelated.Count -gt 0) {
            Write-Host "  Untouched   : $($planUnrelated.Count) unrelated folder(s) (never deleted)" -ForegroundColor DarkGray
            foreach ($u in $planUnrelated) {
                Write-Host "    - $u" -ForegroundColor DarkGray
            }
        }

        Write-Host ''
        Write-Host 'Offsite Reminder: After running a real backup, copy the dated folder to private cloud storage (Google Drive / OneDrive) or an external USB drive.' -ForegroundColor Cyan
        Write-Host 'Dry run complete. Zero files were created or deleted.' -ForegroundColor Green
        exit 0
    }

    # 8. Create backup folder
    if (-not (Test-Path -LiteralPath $resolvedBackupRoot)) {
        $null = New-Item -ItemType Directory -Path $resolvedBackupRoot -Force
    }
    $null = New-Item -ItemType Directory -Path $backupDir -Force

    $artifacts = New-Object System.Collections.Generic.List[object]

    # 9. Create and verify Git bundle (--all)
    Write-Host "Creating Git bundle: $bundleName ..." -ForegroundColor Cyan
    $bundleRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'bundle', 'create', $bundlePath, '--all')
    if ($bundleRes.ExitCode -ne 0) {
        throw "git bundle create failed (exit $($bundleRes.ExitCode)): $($bundleRes.Text)"
    }

    Write-Host "Verifying Git bundle: $bundleName ..." -ForegroundColor Cyan
    $verifyRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'bundle', 'verify', $bundlePath)
    if ($verifyRes.ExitCode -ne 0) {
        throw "git bundle verify failed (exit $($verifyRes.ExitCode)): $($verifyRes.Text)"
    }

    $bundleItem = Get-Item -LiteralPath $bundlePath
    $bundleHash = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash
    $artifacts.Add([PSCustomObject]@{
        Name      = $bundleName
        Path      = $bundlePath
        Role      = 'Full Git bundle (--all refs & tags, verified)'
        SizeBytes = [long]$bundleItem.Length
        Sha256    = $bundleHash
    })

    # 10. Create clean tracked snapshot zip (excludes .git/ and untracked secrets)
    Write-Host "Creating tracked HEAD snapshot zip: $zipName ..." -ForegroundColor Cyan
    $archiveRes = Invoke-GitCaptured -Arguments @('-C', $repoRootNorm, 'archive', '--format=zip', "--output=$zipPath", 'HEAD')
    if ($archiveRes.ExitCode -ne 0) {
        throw "git archive failed (exit $($archiveRes.ExitCode)): $($archiveRes.Text)"
    }

    $zipItem = Get-Item -LiteralPath $zipPath
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    $artifacts.Add([PSCustomObject]@{
        Name      = $zipName
        Path      = $zipPath
        Role      = 'Clean tracked HEAD snapshot zip (excludes .git/ and untracked files)'
        SizeBytes = [long]$zipItem.Length
        Sha256    = $zipHash
    })

    # 11. Copy validated Data JSON (if supplied)
    if ($null -ne $dataJsonInfo) {
        Write-Host "Copying validated Data JSON: $dataJsonDestName ..." -ForegroundColor Cyan
        Copy-Item -LiteralPath $dataJsonInfo.SourcePath -Destination $dataJsonDestPath -Force
        $dataItem = Get-Item -LiteralPath $dataJsonDestPath
        $dataHash = (Get-FileHash -LiteralPath $dataJsonDestPath -Algorithm SHA256).Hash
        $artifacts.Add([PSCustomObject]@{
            Name      = $dataJsonDestName
            Path      = $dataJsonDestPath
            Role      = 'Validated UTF-8 JSON data export'
            SizeBytes = [long]$dataItem.Length
            Sha256    = $dataHash
        })
    }

    # 12. Write backup-manifest.txt (UTF-8 without BOM)
    $manifestLines = New-Object System.Collections.Generic.List[string]
    $manifestLines.Add("$projectName Backup Manifest")
    $manifestLines.Add(('=' * 60))
    $manifestLines.Add("Timestamp (Local) : $($nowLocal.ToString('yyyy-MM-dd HH:mm:ss zzz'))")
    $manifestLines.Add("Timestamp (UTC)   : $($nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    $manifestLines.Add("Backup Folder     : $backupDir")
    $manifestLines.Add("Source Repo       : $repoRootNorm")
    $manifestLines.Add("Branch            : $branch")
    $manifestLines.Add("HEAD Commit Full  : $headFull")
    $manifestLines.Add("HEAD Commit Short : $headShort")
    $manifestLines.Add("version.json      : $($versionInfo.VersionJson)")
    $manifestLines.Add("Latest Git Tag    : $($versionInfo.LatestTag)")
    $manifestLines.Add('')

    if ($dirtyCount -gt 0) {
        $manifestLines.Add("WARNING: $dirtyCount uncommitted/untracked item(s) existed at backup time.")
        $manifestLines.Add('         git bundle and git archive capture committed HEAD only.')
    } else {
        $manifestLines.Add('Working Tree      : Clean (0 uncommitted/untracked items)')
    }
    $manifestLines.Add('')

    $manifestLines.Add('Data JSON Summary')
    $manifestLines.Add(('-' * 60))
    if ($null -ne $dataJsonInfo) {
        $manifestLines.Add("Source File       : $($dataJsonInfo.SourcePath)")
        $manifestLines.Add("Archived As       : $dataJsonDestName")
        $manifestLines.Add("UTF-8 Valid       : Yes")
        foreach ($line in $dataJsonInfo.SummaryLines) {
            $manifestLines.Add($line)
        }
    } else {
        $manifestLines.Add('None provided.')
    }
    $manifestLines.Add('')

    $manifestLines.Add('Artifacts & SHA256 Checksums')
    $manifestLines.Add(('-' * 60))
    foreach ($artifact in $artifacts) {
        $manifestLines.Add("File   : $($artifact.Name)")
        $manifestLines.Add("Role   : $($artifact.Role)")
        $manifestLines.Add("Size   : $(Format-FileSize -Bytes $artifact.SizeBytes)")
        $manifestLines.Add("SHA256 : $($artifact.Sha256)")
        $manifestLines.Add('')
    }

    $manifestLines.Add('Git Bundle Verification')
    $manifestLines.Add(('-' * 60))
    $manifestLines.Add('Status : PASSED (git bundle verify)')
    $manifestLines.Add('')

    $manifestLines.Add('Offsite Cloud Copy Checklist')
    $manifestLines.Add(('-' * 60))
    $manifestLines.Add('[ ] Copy this dated folder to a PRIVATE cloud folder (Google Drive / OneDrive) or encrypted external USB drive.')
    $manifestLines.Add('[ ] Confirm folder permissions are private (not shared via public link).')
    $manifestLines.Add('[ ] Confirm no secrets (.env, *.keystore, *.jks, local.properties) or PII were copied alongside this backup.')
    $manifestLines.Add('[ ] Spot-check SHA256 checksums after upload/copy completes.')
    $manifestLines.Add('[ ] Monthly: run `git bundle verify` and `git clone <bundle> test-restore` in a temp folder, then delete test-restore.')

    $manifestContent = ($manifestLines -join "`r`n") + "`r`n"
    Write-Utf8NoBom -Path $manifestPath -Content $manifestContent
    $manifestItem = Get-Item -LiteralPath $manifestPath

    # 13. Enforce retention on strictly date-named folders only
    $retention = Get-RetentionPlan -BackupRootPath $resolvedBackupRoot -Keep $KeepCount
    $retKeep = @($retention.Keep)
    $retPrune = @($retention.Prune)
    $retUnrelated = @($retention.Unrelated)
    $prunedNames = New-Object System.Collections.Generic.List[string]
    foreach ($oldDir in $retPrune) {
        Remove-Item -LiteralPath $oldDir.FullPath -Recurse -Force
        $prunedNames.Add($oldDir.Name)
    }

    # 14. Print summary
    Write-Host ''
    Write-Host '=== Backup Summary ===' -ForegroundColor Green
    Write-Host "Folder : $backupDir"
    Write-Host 'Files created:'
    foreach ($artifact in $artifacts) {
        Write-Host ("  - {0}  [{1}]  SHA256: {2}" -f $artifact.Name, (Format-FileSize -Bytes $artifact.SizeBytes), $artifact.Sha256)
    }
    Write-Host ("  - {0}  [{1}]" -f $manifestName, (Format-FileSize -Bytes ([long]$manifestItem.Length)))
    Write-Host ''
    Write-Host "Retention (keep latest $KeepCount date-named folder(s)):"
    Write-Host "  Kept   : $($retKeep.Count) folder(s)"
    if ($prunedNames.Count -gt 0) {
        Write-Host "  Pruned : $($prunedNames.Count) folder(s) -> $($prunedNames -join ', ')" -ForegroundColor Yellow
    } else {
        Write-Host '  Pruned : 0 folder(s)'
    }
    if ($retUnrelated.Count -gt 0) {
        Write-Host "  Skipped: $($retUnrelated.Count) unrelated folder(s) untouched" -ForegroundColor DarkGray
    }
    Write-Host ''
    Write-Host 'REMINDER: Copy this dated backup folder to private cloud storage (Google Drive / OneDrive) or an external USB drive.' -ForegroundColor Cyan
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
