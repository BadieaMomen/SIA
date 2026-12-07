param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$NmapArgs
)

$ErrorActionPreference = "Stop"

if (-not $NmapArgs -or $NmapArgs.Count -eq 0) {
    docker run --rm kali-nmap:latest --help
    exit $LASTEXITCODE
}

# Block local, loopback, and private network targets
function Test-IsLocalTarget {
    param([string]$Target)

    $t = $Target.Trim().ToLower()
    if ($t -eq "localhost" -or $t -eq "::1" -or $t -eq "0.0.0.0") {
        return $true
    }

    # Strip CIDR or port if present
    $ipPart = ($t -split "/")[0]
    $ipPart = ($ipPart -split ":")[0]

    if ($ipPart -match "^127\." -or
        $ipPart -match "^10\." -or
        $ipPart -match "^192\.168\." -or
        $ipPart -match "^169\.254\." -or
        $ipPart -match "^172\.(1[6-9]|2[0-9]|3[0-1])\.") {
        return $true
    }

    return $false
}

foreach ($arg in $NmapArgs) {
    if (-not $arg.StartsWith("-") -and -not $arg.StartsWith("/scans")) {
        if (Test-IsLocalTarget $arg) {
            Write-Host "[BLOCKED] Local/private target '$arg' is not allowed." -ForegroundColor Red
            exit 1
        }
    }
}

$scansDir = Join-Path $PSScriptRoot "scans"
if (-not (Test-Path $scansDir)) {
    New-Item -ItemType Directory -Path $scansDir | Out-Null
}

docker run --rm -v "${scansDir}:/scans" kali-nmap:latest @NmapArgs
exit $LASTEXITCODE
