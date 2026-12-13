<#
.SYNOPSIS
    Runs Diskrete's local automated OSS security, workflow, dependency, and code-hotspot audit.

.DESCRIPTION
    Executes local open-source scanners against the Diskrete repository and writes
    a timestamped Markdown summary plus raw tool logs under `reports/audit-<timestamp>/`
    (kept out of git).

.PARAMETER Fast
    Skip slower checks (full git-history gitleaks scan, cargo-deny, and UI knip).

.PARAMETER IncludeBuildChecks
    Also run cargo fmt/clippy and UI typecheck/lint checks.

.PARAMETER InstallTools
    Download and SHA-256 verify missing OSS audit CLIs into %USERPROFILE%\.local\bin.

.PARAMETER Strict
    Exit with code 1 if any Gate check fails.
#>
[CmdletBinding()]
param(
    [switch]$Fast,
    [switch]$IncludeBuildChecks,
    [switch]$InstallTools,
    [switch]$Strict
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$LocalBin = Join-Path $env:USERPROFILE '.local\bin'
if (Test-Path $LocalBin) {
    $env:PATH = "$LocalBin;$env:PATH"
}

function Install-AuditTools {
    New-Item -ItemType Directory -Force -Path $LocalBin | Out-Null
    $tmpDir = Join-Path $env:TEMP ('diskrete-audit-tools-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

    $manifest = @(
        @{ name = 'gitleaks';    exe = 'gitleaks.exe';    url = 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip';           sha256 = 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e'; kind = 'zip' }
        @{ name = 'trivy';       exe = 'trivy.exe';       url = 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip';            sha256 = 'a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb'; kind = 'zip' }
        @{ name = 'osv-scanner'; exe = 'osv-scanner.exe'; url = 'https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe';              sha256 = '7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800'; kind = 'exe' }
        @{ name = 'zizmor';      exe = 'zizmor.exe';      url = 'https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-pc-windows-msvc.zip';          sha256 = 'f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b'; kind = 'zip' }
        @{ name = 'actionlint';  exe = 'actionlint.exe';  url = 'https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_amd64.zip';         sha256 = '6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9'; kind = 'zip' }
        @{ name = 'shellcheck';  exe = 'shellcheck.exe';  url = 'https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.zip';                   sha256 = '42c9b96f4fe8a066c2895af28eb6ddfc95cc90ec17d0b7ddb8ced40237418507'; kind = 'zip' }
    )

    try {
        foreach ($item in $manifest) {
            if (Get-Command $item.name -ErrorAction SilentlyContinue) {
                continue
            }
            $dl = Join-Path $tmpDir ($item.name + '.' + $item.kind)
            Write-Host "Installing $($item.name)..."
            Invoke-WebRequest -UseBasicParsing -Uri $item.url -OutFile $dl
            $actual = (Get-FileHash -Path $dl -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $item.sha256) {
                throw "SHA-256 mismatch for $($item.name): expected $($item.sha256), got $actual"
            }
            if ($item.kind -eq 'exe') {
                Copy-Item -Force $dl (Join-Path $LocalBin $item.exe)
            } else {
                $exDir = Join-Path $tmpDir $item.name
                Expand-Archive -Path $dl -DestinationPath $exDir -Force
                $bin = Get-ChildItem -Path $exDir -Recurse -Filter $item.exe | Select-Object -First 1
                if (-not $bin) {
                    throw "Executable $($item.exe) not found in archive for $($item.name)"
                }
                Copy-Item -Force $bin.FullName (Join-Path $LocalBin $item.exe)
            }
            Write-Host "Installed $($item.name) (SHA-256 verified)"
        }
    } finally {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }

    $env:PATH = "$LocalBin;$env:PATH"
}

if ($InstallTools) {
    Install-AuditTools
}

$Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ReportDir = Join-Path $RepoRoot "reports\audit-$Timestamp"
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

$Results = New-Object System.Collections.Generic.List[object]

function Invoke-AuditStep {
    param(
        [string]$Name,
        [ValidateSet('Gate', 'Advisory')]
        [string]$Kind,
        [string]$LogFile,
        [string]$RequiredCommand,
        [scriptblock]$Action
    )

    $logPath = Join-Path $ReportDir $LogFile
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    if ($RequiredCommand -and -not (Get-Command $RequiredCommand -ErrorAction SilentlyContinue)) {
        $sw.Stop()
        "Missing command '$RequiredCommand'. Re-run with -InstallTools." | Out-File -FilePath $logPath -Encoding utf8
        $Results.Add([PSCustomObject]@{
            Name     = $Name
            Kind     = $Kind
            Status   = 'MISSING'
            ExitCode = -1
            Seconds  = [math]::Round($sw.Elapsed.TotalSeconds, 1)
            Log      = $LogFile
        })
        return
    }

    $global:LASTEXITCODE = 0
    $output = & $Action 2>&1
    $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    $sw.Stop()

    $output | Out-File -FilePath $logPath -Encoding utf8

    $status = if ($exitCode -eq 0) {
        'PASS'
    } elseif ($Kind -eq 'Gate') {
        'FAIL'
    } else {
        'FINDINGS'
    }

    $Results.Add([PSCustomObject]@{
        Name     = $Name
        Kind     = $Kind
        Status   = $status
        ExitCode = $exitCode
        Seconds  = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        Log      = $LogFile
    })
}

Push-Location $RepoRoot
try {
    $Lockfiles = @(
        'Cargo.lock',
        'src-tauri/Cargo.lock',
        'tools/diskrete-wfp-helper/Cargo.lock',
        'fuzz/Cargo.lock',
        'ui/pnpm-lock.yaml'
    )

    Write-Host "Running Diskrete OSS audit in $RepoRoot ..."

    # --- GATES ---
    Invoke-AuditStep -Name 'Gitleaks (working tree)' -Kind 'Gate' -LogFile 'gitleaks-dir.log' -RequiredCommand 'gitleaks' -Action {
        & gitleaks dir --redact --no-banner .
    }

    if (-not $Fast) {
        Invoke-AuditStep -Name 'Gitleaks (git history)' -Kind 'Gate' -LogFile 'gitleaks-git.log' -RequiredCommand 'gitleaks' -Action {
            & gitleaks git --redact --no-banner
        }
    }

    Invoke-AuditStep -Name 'Trivy (HIGH/CRITICAL fixable + Dockerfile)' -Kind 'Gate' -LogFile 'trivy-gate.log' -RequiredCommand 'trivy' -Action {
        $worst = 0
        foreach ($lf in $Lockfiles) {
            Write-Output "=== $lf ==="
            & trivy fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --disable-telemetry --quiet $lf
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
        }
        Write-Output "=== packaging/docker ==="
        & trivy config --severity HIGH,CRITICAL --exit-code 1 --disable-telemetry --quiet packaging/docker
        if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
        $global:LASTEXITCODE = $worst
    }

    Invoke-AuditStep -Name 'Zizmor (medium+ gate)' -Kind 'Gate' -LogFile 'zizmor-gate.log' -RequiredCommand 'zizmor' -Action {
        & zizmor --offline --strict-collection --min-severity=medium --min-confidence=medium .github/workflows
    }

    Invoke-AuditStep -Name 'Actionlint (.github/workflows)' -Kind 'Gate' -LogFile 'actionlint.log' -RequiredCommand 'actionlint' -Action {
        & actionlint
    }

    Invoke-AuditStep -Name 'ShellCheck (packaging & tests scripts)' -Kind 'Gate' -LogFile 'shellcheck.log' -RequiredCommand 'shellcheck' -Action {
        $shFiles = Get-ChildItem -Path packaging, tests -Recurse -Filter '*.sh' -File | ForEach-Object { $_.FullName }
        if ($shFiles.Count -gt 0) {
            & shellcheck @shFiles
        } else {
            Write-Output 'No .sh files found.'
            $global:LASTEXITCODE = 0
        }
    }

    Invoke-AuditStep -Name 'pnpm audit (UI HIGH+)' -Kind 'Gate' -LogFile 'pnpm-audit.log' -RequiredCommand 'pnpm' -Action {
        & pnpm --dir ui audit --audit-level=high
    }

    if (-not $Fast) {
        Invoke-AuditStep -Name 'cargo-deny (workspace, tauri, wfp-helper)' -Kind 'Gate' -LogFile 'cargo-deny.log' -RequiredCommand 'cargo' -Action {
            $worst = 0
            foreach ($manifest in @('Cargo.toml', 'src-tauri/Cargo.toml', 'tools/diskrete-wfp-helper/Cargo.toml')) {
                Write-Output "=== $manifest ==="
                & cargo deny --manifest-path $manifest check
                if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
            }
            $global:LASTEXITCODE = $worst
        }
    }

    # --- ADVISORIES ---
    Invoke-AuditStep -Name 'Trivy (all severities)' -Kind 'Advisory' -LogFile 'trivy-all.log' -RequiredCommand 'trivy' -Action {
        $worst = 0
        foreach ($lf in $Lockfiles) {
            Write-Output "=== $lf ==="
            & trivy fs --scanners vuln --exit-code 1 --disable-telemetry --quiet $lf
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
        }
        Write-Output "=== packaging/docker ==="
        & trivy config --exit-code 1 --disable-telemetry --quiet packaging/docker
        if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
        $global:LASTEXITCODE = $worst
    }

    Invoke-AuditStep -Name 'OSV-Scanner (all 5 lockfiles)' -Kind 'Advisory' -LogFile 'osv-scanner.log' -RequiredCommand 'osv-scanner' -Action {
        & osv-scanner scan source `
            -L Cargo.lock `
            -L src-tauri/Cargo.lock `
            -L tools/diskrete-wfp-helper/Cargo.lock `
            -L fuzz/Cargo.lock `
            -L ui/pnpm-lock.yaml
    }

    Invoke-AuditStep -Name 'Zizmor (full hardening report)' -Kind 'Advisory' -LogFile 'zizmor-full.log' -RequiredCommand 'zizmor' -Action {
        & zizmor --offline --strict-collection .github/workflows
    }

    if (-not $Fast) {
        Invoke-AuditStep -Name 'Knip (UI dead code & unused exports)' -Kind 'Advisory' -LogFile 'knip.log' -RequiredCommand 'pnpm' -Action {
            & pnpm --dir ui dlx knip --no-progress
        }
    }

    if ($IncludeBuildChecks) {
        Invoke-AuditStep -Name 'Cargo fmt + clippy (workspace)' -Kind 'Gate' -LogFile 'cargo-fmt-clippy.log' -RequiredCommand 'cargo' -Action {
            $worst = 0
            & cargo fmt --all -- --check
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
            & cargo clippy --workspace --all-targets --locked -- -D warnings
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
            $global:LASTEXITCODE = $worst
        }

        Invoke-AuditStep -Name 'UI typecheck + lint + policy' -Kind 'Gate' -LogFile 'ui-lint-typecheck.log' -RequiredCommand 'pnpm' -Action {
            $worst = 0
            & pnpm --dir ui typecheck
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
            & pnpm --dir ui lint
            if ($LASTEXITCODE -ne 0) { $worst = $LASTEXITCODE }
            $global:LASTEXITCODE = $worst
        }
    }

    # --- GIT CHURN x LOC CODE HOTSPOTS ---
    $counts = @{}
    git log --format= --name-only -n 100 | Where-Object {
        $_ -and
        (Test-Path $_) -and
        ($_ -match '\.(rs|ts|tsx|js|mjs|yml|yaml|sh|ps1|iss)$') -and
        ($_ -notmatch '(^|/)tests(/|_)|\.test\.|Cargo\.lock|pnpm-lock\.yaml')
    } | ForEach-Object {
        if ($counts.ContainsKey($_)) { $counts[$_]++ } else { $counts[$_] = 1 }
    }

    $hotspots = $counts.GetEnumerator() | ForEach-Object {
        $lines = (Get-Content -LiteralPath $_.Key -ErrorAction SilentlyContinue | Measure-Object -Line).Lines
        [PSCustomObject]@{
            Commits = $_.Value
            Lines   = $lines
            Score   = $_.Value * $lines
            File    = $_.Key
        }
    } | Sort-Object Score -Descending | Select-Object -First 15

    $hotspots | Format-Table -AutoSize | Out-File -FilePath (Join-Path $ReportDir 'hotspots.txt') -Encoding utf8

    # --- SUMMARY MARKDOWN ---
    $headSha = (git rev-parse --short HEAD 2>$null)
    $branch = (git rev-parse --abbrev-ref HEAD 2>$null)
    $dirtyCount = (git status --porcelain | Measure-Object).Count

    $md = New-Object System.Collections.Generic.List[string]
    $md.Add("# Diskrete Local OSS Audit Report ($Timestamp)")
    $md.Add("")
    $md.Add("- **Branch / HEAD:** ``$branch`` @ ``$headSha`` (working tree changes: $dirtyCount)")
    $md.Add("- **Mode:** $(if ($Fast) { 'Fast' } else { 'Full' })$(if ($IncludeBuildChecks) { ' + BuildChecks' } else { '' })")
    $md.Add("")
    $md.Add("## Scanner Results")
    $md.Add("")
    $md.Add("| Check | Kind | Status | Time (s) | Log |")
    $md.Add("| :--- | :--- | :--- | ---: | :--- |")
    foreach ($r in $Results) {
        $md.Add("| $($r.Name) | $($r.Kind) | **$($r.Status)** | $($r.Seconds) | ``$($r.Log)`` |")
    }
    $md.Add("")
    $md.Add("## Top Source & Workflow Hotspots (Last 100 Commits, Churn x LOC)")
    $md.Add("")
    $md.Add("| Commits | Lines | Score | File |")
    $md.Add("| ---: | ---: | ---: | :--- |")
    foreach ($h in $hotspots) {
        $md.Add("| $($h.Commits) | $($h.Lines) | $($h.Score) | ``$($h.File)`` |")
    }

    $summaryPath = Join-Path $ReportDir 'summary.md'
    $md | Out-File -FilePath $summaryPath -Encoding utf8

    Write-Host ""
    $Results | Format-Table Name, Kind, Status, Seconds, Log -AutoSize
    Write-Host "Full report written to: $summaryPath"

    $gateFailures = @($Results | Where-Object { $_.Kind -eq 'Gate' -and $_.Status -ne 'PASS' })
    if ($Strict -and $gateFailures.Count -gt 0) {
        exit 1
    }
} finally {
    Pop-Location
}
