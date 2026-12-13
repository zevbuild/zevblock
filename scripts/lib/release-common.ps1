# Father-of-Main shared release helpers for ZevBlock.
# PowerShell 5.1+ compatible (no PS7-only operators).

Set-StrictMode -Version Latest

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Content
    )

    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

function Invoke-GitCaptured {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & git @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }

    $lines = @()
    if ($null -ne $raw) {
        $lines = @($raw | ForEach-Object { [string]$_ })
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = $lines
        Text     = ($lines -join [Environment]::NewLine).Trim()
    }
}

function Get-RepoRoot {
    $res = Invoke-GitCaptured -Arguments @('rev-parse', '--show-toplevel')
    if ($res.ExitCode -ne 0) {
        throw "Failed to determine git repository root: $($res.Text)"
    }

    $root = if ($res.Output.Count -gt 0) { ([string]$res.Output[0]).Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($root)) {
        throw "Git returned an empty repository root."
    }

    return ($root -replace '/', '\').TrimEnd('\')
}

function Assert-OnMainAndSynced {
    param(
        [switch]$AllowOffline
    )

    $branchRes = Invoke-GitCaptured -Arguments @('rev-parse', '--abbrev-ref', 'HEAD')
    if ($branchRes.ExitCode -ne 0) {
        throw "Failed to determine current git branch: $($branchRes.Text)"
    }

    $branch = if ($branchRes.Output.Count -gt 0) { ([string]$branchRes.Output[0]).Trim() } else { '' }
    if ($branch -ne 'main') {
        throw "Must be on branch 'main' (currently on '$branch')."
    }

    $fetchOk = $true
    $fetchRes = Invoke-GitCaptured -Arguments @('fetch', 'origin', 'main', '--tags')
    if ($fetchRes.ExitCode -ne 0) {
        $fetchOk = $false
        if ($AllowOffline) {
            Write-Warning "Could not fetch from origin (continuing offline): $($fetchRes.Text)"
        } else {
            throw "Failed to fetch origin main --tags: $($fetchRes.Text)"
        }
    }

    $ahead = 0
    $behind = 0
    $revListRes = Invoke-GitCaptured -Arguments @('rev-list', '--left-right', '--count', 'HEAD...origin/main')
    if ($revListRes.ExitCode -ne 0) {
        if ($AllowOffline -and -not $fetchOk) {
            Write-Warning "Could not compare HEAD with origin/main while offline: $($revListRes.Text)"
        } else {
            throw "Failed to compare HEAD with origin/main: $($revListRes.Text)"
        }
    } else {
        $countsText = if ($revListRes.Output.Count -gt 0) { ([string]$revListRes.Output[0]).Trim() } else { '' }
        $parts = $countsText -split '\s+'
        if ($parts.Count -lt 2) {
            throw "Unexpected output from git rev-list --left-right --count: '$countsText'"
        }
        $ahead = [int]$parts[0]
        $behind = [int]$parts[1]

        if ($behind -gt 0 -and $ahead -gt 0) {
            throw "Branch 'main' has diverged from origin/main (ahead $ahead, behind $behind). Reconcile before releasing."
        }
        if ($behind -gt 0) {
            throw "Branch 'main' is behind origin/main by $behind commit(s). Pull/rebase before releasing."
        }
    }

    return [PSCustomObject]@{
        Branch  = $branch
        Ahead   = $ahead
        Behind  = $behind
        FetchOk = $fetchOk
    }
}

function Test-ReleaseTagFormat {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Tag
    )

    return ($Tag -match '^v\d{4}\.\d{2}\.\d{2}\.\d+$')
}

function Get-NextReleaseTag {
    param(
        [datetime]$Date = [DateTime]::UtcNow
    )

    $prefix = "v{0}" -f $Date.ToString('yyyy.MM.dd')
    $tagsRes = Invoke-GitCaptured -Arguments @('tag', '-l', "$prefix.*")
    if ($tagsRes.ExitCode -ne 0) {
        throw "Failed to list existing git tags for prefix '$prefix.*': $($tagsRes.Text)"
    }
    $existingTags = $tagsRes.Output

    $maxNum = 0
    $pattern = '^' + [regex]::Escape($prefix) + '\.(\d+)$'
    foreach ($line in $existingTags) {
        $tag = ([string]$line).Trim()
        if ($tag -match $pattern) {
            $num = [int]$Matches[1]
            if ($num -gt $maxNum) {
                $maxNum = $num
            }
        }
    }

    $nextNum = $maxNum + 1
    return "$prefix.$nextNum"
}

function Get-AndroidVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $gradlePath = Join-Path $RepoRoot 'app\build.gradle.kts'
    if (-not (Test-Path -LiteralPath $gradlePath)) {
        throw "Android Gradle file not found: $gradlePath"
    }

    $content = [System.IO.File]::ReadAllText($gradlePath, [System.Text.Encoding]::UTF8)

    $codeMatch = [regex]::Match($content, '(?m)^(\s*versionCode\s*=\s*)(\d+)(\s*)$')
    if (-not $codeMatch.Success) {
        throw "Could not parse versionCode from $gradlePath"
    }

    $nameMatch = [regex]::Match($content, '(?m)^(\s*versionName\s*=\s*)(["''])([^"'']+)\2(\s*)$')
    if (-not $nameMatch.Success) {
        throw "Could not parse versionName from $gradlePath"
    }

    return @{
        VersionCode = [int]$codeMatch.Groups[2].Value
        VersionName = [string]$nameMatch.Groups[3].Value
    }
}

function Set-AndroidVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [int]$VersionCode,

        [Parameter(Mandatory = $true)]
        [string]$VersionName
    )

    $gradlePath = Join-Path $RepoRoot 'app\build.gradle.kts'
    if (-not (Test-Path -LiteralPath $gradlePath)) {
        throw "Android Gradle file not found: $gradlePath"
    }

    $content = [System.IO.File]::ReadAllText($gradlePath, [System.Text.Encoding]::UTF8)

    $codeRegex = New-Object System.Text.RegularExpressions.Regex('(?m)^(\s*versionCode\s*=\s*)(\d+)(\s*)$')
    if (-not $codeRegex.IsMatch($content)) {
        throw "Could not locate versionCode in $gradlePath"
    }

    $nameRegex = New-Object System.Text.RegularExpressions.Regex('(?m)^(\s*versionName\s*=\s*)(["''])([^"'']+)\2(\s*)$')
    if (-not $nameRegex.IsMatch($content)) {
        throw "Could not locate versionName in $gradlePath"
    }

    $updated = $codeRegex.Replace($content, "`${1}$VersionCode`${3}", 1)
    $updated = $nameRegex.Replace($updated, "`${1}`${2}$VersionName`${2}`${4}", 1)

    Write-Utf8NoBom -Path $gradlePath -Content $updated
}

function Update-ServiceWorkerVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [string]$Tag
    )

    $swPath = Join-Path $RepoRoot 'sw.js'
    if (-not (Test-Path -LiteralPath $swPath)) {
        return $false
    }

    $content = [System.IO.File]::ReadAllText($swPath, [System.Text.Encoding]::UTF8)
    $updated = $content
    $changed = $false

    $versionRegex = New-Object System.Text.RegularExpressions.Regex('(?m)(\b(?:const|let|var)\s+(?:VERSION|CACHE_VERSION)\s*=\s*)(["''])([^"'']+)\2')
    if ($versionRegex.IsMatch($updated)) {
        $updated = $versionRegex.Replace($updated, "`${1}`${2}$Tag`${2}")
        $changed = $true
    } else {
        $fallbackRegex = New-Object System.Text.RegularExpressions.Regex('(?m)(\b(?:VERSION|CACHE_VERSION)\s*[:=]\s*)(["''])([^"'']+)\2')
        if ($fallbackRegex.IsMatch($updated)) {
            $updated = $fallbackRegex.Replace($updated, "`${1}`${2}$Tag`${2}")
            $changed = $true
        }
    }

    if ($changed) {
        Write-Utf8NoBom -Path $swPath -Content $updated
    }

    return $changed
}

function Update-VersionJson {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [string]$Tag,

        [Parameter(Mandatory = $true)]
        [string]$Summary,

        [Parameter(Mandatory = $true)]
        [string]$Commit,

        [Parameter(Mandatory = $true)]
        [int]$VersionCode,

        [Parameter(Mandatory = $true)]
        [string]$VersionName,

        [string]$Branch = 'main'
    )

    $versionJsonPath = Join-Path $RepoRoot 'version.json'
    $payload = [ordered]@{
        tag         = $Tag
        branch      = $Branch
        commit      = $Commit
        releasedAt  = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        summary     = $Summary
        versionCode = [int]$VersionCode
        versionName = $VersionName
    }

    $json = ($payload | ConvertTo-Json -Depth 4) -replace "`r`n", "`n"
    if (-not $json.EndsWith("`n")) {
        $json += "`n"
    }

    Write-Utf8NoBom -Path $versionJsonPath -Content $json
}

function Prepend-ChangelogEntry {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [string]$Tag,

        [Parameter(Mandatory = $true)]
        [string]$Summary,

        [Parameter(Mandatory = $true)]
        [int]$VersionCode,

        [Parameter(Mandatory = $true)]
        [string]$VersionName,

        [Parameter(Mandatory = $true)]
        [string]$Commit,

        [string]$Type = 'Release',

        [string]$RolledBackTo = ''
    )

    $changelogPath = Join-Path $RepoRoot 'CHANGELOG.md'
    if (-not (Test-Path -LiteralPath $changelogPath)) {
        throw "CHANGELOG.md not found: $changelogPath"
    }

    $content = [System.IO.File]::ReadAllText($changelogPath, [System.Text.Encoding]::UTF8)
    $eol = if ($content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $dateStr = [DateTime]::UtcNow.ToString('yyyy-MM-dd')

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("## [$Tag] - $dateStr")
    $lines.Add('')
    $lines.Add("- **Type:** $Type")
    if (-not [string]::IsNullOrWhiteSpace($RolledBackTo)) {
        $lines.Add("- **Rolled Back To:** ``$RolledBackTo``")
    }
    $lines.Add("- **Version:** ``$VersionName`` (``versionCode $VersionCode``)")
    $lines.Add("- **Commit:** ``$Commit``")
    $lines.Add("- **Summary:** $Summary")

    $entryBlock = ($lines -join $eol)

    $dividerMatch = [regex]::Match($content, '(?m)^---\s*$')
    if ($dividerMatch.Success) {
        $insertPos = $dividerMatch.Index + $dividerMatch.Length
        $before = $content.Substring(0, $insertPos)
        $after = $content.Substring($insertPos).TrimStart("`r", "`n")
        if ([string]::IsNullOrEmpty($after)) {
            $newContent = $before + $eol + $eol + $entryBlock + $eol
        } else {
            $newContent = $before + $eol + $eol + $entryBlock + $eol + $eol + $after
        }
    } else {
        $trimmed = $content.TrimEnd("`r", "`n")
        $newContent = $trimmed + $eol + $eol + '---' + $eol + $eol + $entryBlock + $eol
    }

    Write-Utf8NoBom -Path $changelogPath -Content $newContent
}

function Invoke-StaticAudit {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $errors = New-Object System.Collections.Generic.List[string]

    # 1. Verify required files exist
    $requiredFiles = @(
        'version.json',
        'CHANGELOG.md',
        'app\build.gradle.kts',
        '.githooks\pre-push',
        'gradlew.bat'
    )
    foreach ($relPath in $requiredFiles) {
        $fullPath = Join-Path $RepoRoot $relPath
        if (-not (Test-Path -LiteralPath $fullPath)) {
            $errors.Add("Missing required file: $relPath")
        }
    }

    # 2. Validate version.json schema and required keys
    $versionJsonPath = Join-Path $RepoRoot 'version.json'
    if (Test-Path -LiteralPath $versionJsonPath) {
        try {
            $rawJson = [System.IO.File]::ReadAllText($versionJsonPath, [System.Text.Encoding]::UTF8)
            $parsed = $rawJson | ConvertFrom-Json
            $requiredKeys = @('tag', 'branch', 'commit', 'releasedAt', 'summary')
            foreach ($key in $requiredKeys) {
                $prop = $parsed.PSObject.Properties[$key]
                if ($null -eq $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                    $errors.Add("version.json is missing or has empty required key: '$key'")
                }
            }
        } catch {
            $errors.Add("version.json failed to parse as valid JSON: $($_.Exception.Message)")
        }
    }

    # 3. Validate Android versionCode/versionName parse
    $gradlePath = Join-Path $RepoRoot 'app\build.gradle.kts'
    if (Test-Path -LiteralPath $gradlePath) {
        try {
            $null = Get-AndroidVersion -RepoRoot $RepoRoot
        } catch {
            $errors.Add("Android version check failed: $($_.Exception.Message)")
        }
    }

    # 4. Check tracked text files for unresolved git conflict markers
    $markerLeft = '^' + ('<' * 7) + ' '
    $markerMid = '^' + ('=' * 7) + '$'
    $markerRight = '^' + ('>' * 7) + ' '
    $conflictPattern = "$markerLeft|$markerMid|$markerRight"

    $grepRes = Invoke-GitCaptured -Arguments @('-C', $RepoRoot, 'grep', '-n', '-I', '-E', $conflictPattern)
    if ($grepRes.ExitCode -eq 0 -and $grepRes.Output.Count -gt 0) {
        $preview = ($grepRes.Output | Select-Object -First 10) -join '; '
        $errors.Add("Unresolved git conflict marker(s) found: $preview")
    } elseif ($grepRes.ExitCode -gt 1) {
        $errors.Add("git grep conflict check failed (exit $($grepRes.ExitCode)): $($grepRes.Text)")
    }

    # 5. Check no sensitive files are staged (.env, *.jks, *.keystore, excluding .env.example)
    $stagedRes = Invoke-GitCaptured -Arguments @('-C', $RepoRoot, 'diff', '--cached', '--name-only')
    if ($stagedRes.ExitCode -ne 0) {
        $errors.Add("Failed to inspect staged files: $($stagedRes.Text)")
    } else {
        foreach ($line in $stagedRes.Output) {
            $file = ([string]$line).Trim()
            if ([string]::IsNullOrWhiteSpace($file)) {
                continue
            }
            $leaf = [System.IO.Path]::GetFileName($file)
            if ($leaf -eq '.env.example') {
                continue
            }
            if ($leaf -eq '.env' -or $leaf -like '*.jks' -or $leaf -like '*.keystore') {
                $errors.Add("Sensitive file is staged: $file")
            }
        }
    }

    if ($errors.Count -gt 0) {
        $formatted = ($errors | ForEach-Object { "  - $_" }) -join [Environment]::NewLine
        throw "Static audit failed with $($errors.Count) error(s):$([Environment]::NewLine)$formatted"
    }
}

function Confirm-Action {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Prompt,

        [switch]$Yes
    )

    if ($Yes) {
        return $true
    }

    $answer = Read-Host "$Prompt [y/N]"
    if ($null -eq $answer) {
        return $false
    }

    $normalized = $answer.Trim().ToLowerInvariant()
    return ($normalized -eq 'y' -or $normalized -eq 'yes')
}

function Test-CleanWorkingTree {
    $statusRes = Invoke-GitCaptured -Arguments @('status', '--porcelain')
    if ($statusRes.ExitCode -ne 0) {
        throw "Failed to check git working tree status: $($statusRes.Text)"
    }

    return [string]::IsNullOrEmpty($statusRes.Text)
}
