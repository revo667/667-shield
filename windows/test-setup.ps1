# A disposable hosted runner only. Never replace a developer's installed task.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:SHIELD_RUNNER -ne 'github-hosted') {
    throw 'Only run on a disposable GitHub-hosted Windows runner.'
}
$root = Join-Path $env:ProgramFiles '667 Shield'
function Get-ShieldTask {
    Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq '667 Shield'
}
if ((Test-Path $root) -or (Get-ShieldTask)) { throw 'Existing installation' }
function Invoke-Setup([string]$File, [string]$LogName) {
    $log = Join-Path $env:RUNNER_TEMP $LogName
    $process = Start-Process -FilePath $File -ArgumentList @('/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES',"/LOG=`"$log`"") -PassThru -Wait
    if ($process.ExitCode -ne 0) {
        Get-Content $log -Tail 30
        throw "Setup failed with exit code $($process.ExitCode)"
    }
}
try {
    Invoke-Setup (Resolve-Path 'dist/667-Shield-Setup.exe').Path 'install.log'
    if (!(Test-Path "$root\667 Shield.exe")) { throw 'Desktop executable missing' }
    $task = Get-ShieldTask
    if ($task.Principal.RunLevel -ne 'Highest' -or $task.Actions.Execute -ne "$root\shield667.exe" -or
        $task.Actions.Arguments -ne 'run --resident') { throw 'Unexpected task configuration' }
    Write-Host "Verified logon task configuration. Task state: $($task.State)"
} finally {
    if (Test-Path "$root\unins000.exe") {
        Invoke-Setup "$root\unins000.exe" 'uninstall.log'
    }
}
if ((Get-ShieldTask) -or (Test-Path "$root\shield667.exe")) { throw 'Uninstall incomplete' }
