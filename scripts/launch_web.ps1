param([switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$siteUrl = 'http://127.0.0.1:8080/'
$launchLock = New-Object System.Threading.Mutex($false, 'Local\NodeScopeWebLauncher8080')
$lockHeld = $false

function Test-NodeScopeReady {
    try {
        $response = Invoke-RestMethod -Uri ($siteUrl + 'openapi.json') -TimeoutSec 2
        return $response.info.title -eq 'NodeScope'
    } catch {
        return $false
    }
}

try {
    try { $lockHeld = $launchLock.WaitOne(30000) }
    catch [System.Threading.AbandonedMutexException] { $lockHeld = $true }
    if (-not $lockHeld) { throw 'Another NodeScope launch is still pending. Please try again.' }

    if (-not (Test-NodeScopeReady)) {
        $portProbe = New-Object System.Net.Sockets.TcpClient
        try {
            $portProbe.Connect('127.0.0.1', 8080)
            throw 'Port 8080 is occupied by another service. Close it before opening NodeScope.'
        } catch [System.Net.Sockets.SocketException] {
            # No listener: start the local application.
        } finally {
            $portProbe.Dispose()
        }

        $pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $pythonPath)) {
            throw 'NodeScope Python environment is missing. Restore the project environment first.'
        }
        $logDirectory = Join-Path $projectRoot 'work'
        New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
        $env:PYTHONUTF8 = '1'
        $env:PYTHONIOENCODING = 'utf-8'
        $serverProcess = Start-Process -FilePath $pythonPath -ArgumentList 'web.py' `
            -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $logDirectory 'web-desktop.out.log') `
            -RedirectStandardError (Join-Path $logDirectory 'web-desktop.err.log')

        $ready = $false
        $deadline = [DateTime]::UtcNow.AddSeconds(25)
        while ([DateTime]::UtcNow -lt $deadline) {
            if (Test-NodeScopeReady) { $ready = $true; break }
            $serverProcess.Refresh()
            if ($serverProcess.HasExited) { break }
            Start-Sleep -Milliseconds 400
        }
        if (-not $ready) {
            throw "NodeScope did not become ready. See $logDirectory\web-desktop.err.log"
        }
    }

    if (-not $NoBrowser) { Start-Process $siteUrl }
    Write-Output "NodeScope ready: $siteUrl"
} catch {
    if ($NoBrowser) { throw }
    $popup = New-Object -ComObject WScript.Shell
    $null = $popup.Popup($_.Exception.Message, 0, 'NodeScope', 16)
    exit 1
} finally {
    if ($lockHeld) { $launchLock.ReleaseMutex() }
    $launchLock.Dispose()
}
