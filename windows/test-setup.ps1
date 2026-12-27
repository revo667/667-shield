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
    if (Select-String -Quiet -SimpleMatch 'raised an exception' "$env:RUNNER_TEMP/install.log") {
        throw 'Setup reported an exception'
    }
    if (!(Test-Path "$root\667 Shield.exe")) { throw 'Desktop executable missing' }
    # Read the scheduler's native values; CIM may expose RunLevel as a number.
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $task = $service.GetFolder('\').GetTask('667 Shield')
    $action = $task.Definition.Actions.Item(1)
    $level = $task.Definition.Principal.RunLevel
    Write-Host "Level $level, action $($action.Path), arguments $($action.Arguments), state $($task.State)"
    if ($level -ne 1 -or $action.Path.Trim('"') -ne "$root\shield667.exe" -or
        $action.Arguments -ne 'run --resident') { throw 'Unexpected task configuration' }
} catch {
    Get-Content "$env:RUNNER_TEMP/install.log" -Tail 36
    throw
} finally {
    if (Test-Path "$root\unins000.exe") {
        Invoke-Setup "$root\unins000.exe" 'uninstall.log'
    }
}
if ((Get-ShieldTask) -or (Test-Path "$root\shield667.exe")) { throw 'Uninstall incomplete' }
