param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$NmapArgs
)

$ErrorActionPreference = "Stop"

if (-not $NmapArgs -or $NmapArgs.Count -eq 0) {
    docker run --rm kali-nmap:latest --help
    exit $LASTEXITCODE
}

# Enforce SIA Allowlist policy (Default DENY unless explicitly allowed via SIA_ALLOWED_TARGETS)
$allowedRaw = $env:SIA_ALLOWED_TARGETS
if ([string]::IsNullOrWhiteSpace($allowedRaw)) {
    Write-Host "[BLOCKED] SIA_ALLOWED_TARGETS is not set. Default policy is DENY." -ForegroundColor Red
    exit 1
}

$allowedList = $allowedRaw.Split(",") | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -ne "" }

function Test-IsAllowedTarget {
    param([string]$Target)
    $t = $Target.Trim().ToLower()
    foreach ($allowed in $allowedList) {
        if ($t -eq $allowed -or $t.EndsWith(".$allowed")) {
            return $true
        }
    }
    return $false
}

foreach ($arg in $NmapArgs) {
    if (-not $arg.StartsWith("-") -and -not $arg.StartsWith("/scans")) {
        if (-not (Test-IsAllowedTarget $arg)) {
            Write-Host "[BLOCKED] Target '$arg' is not in SIA_ALLOWED_TARGETS allowlist." -ForegroundColor Red
            exit 1
        }
    }
}

$siaRoot = Split-Path -Parent $PSScriptRoot
$scansDir = Join-Path $siaRoot "scans"
if (-not (Test-Path $scansDir)) {
    New-Item -ItemType Directory -Path $scansDir | Out-Null
}

docker run --rm -v "${scansDir}:/scans" kali-nmap:latest @NmapArgs
exit $LASTEXITCODE
