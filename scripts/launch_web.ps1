param([switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $PSScriptRoot 'launch_ui.py'
$extraArgs = @()
if ($NoBrowser) { $extraArgs += '--no-browser' }

function Test-Python310 {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$PrefixArgs = @()
    )
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $probeArgs = @($PrefixArgs) + @('-c', 'import sys; sys.exit(sys.version_info < (3, 10))')
        & $Exe @probeArgs *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

$venvPython = Join-Path $projectRoot '.venv\Scripts\python.exe'
$pythonCmd = $null
$prefixArgs = @()

if ((Test-Path -LiteralPath $venvPython) -and (Test-Python310 -Exe $venvPython)) {
    $pythonCmd = $venvPython
} else {
    $sysPython = Get-Command python -ErrorAction SilentlyContinue
    if ($sysPython -and (Test-Python310 -Exe $sysPython.Source)) {
        $pythonCmd = $sysPython.Source
    } else {
        $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($pyLauncher -and (Test-Python310 -Exe $pyLauncher.Source -PrefixArgs @('-3'))) {
            $pythonCmd = $pyLauncher.Source
            $prefixArgs = @('-3')
        }
    }
}

if (-not $pythonCmd) {
    throw '未检测到可用的 Python 3.10+，请安装官方 Python 3.10+ 或下载 GitHub Release 免安装版。'
}

$invokeArgs = @($prefixArgs) + @($scriptPath) + @($extraArgs)
& $pythonCmd @invokeArgs
exit $LASTEXITCODE
