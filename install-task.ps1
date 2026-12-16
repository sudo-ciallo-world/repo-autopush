# Registers the daily windowless run. Idempotent: re-running replaces the task.
$name = 'RepoAutoPush-Daily'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$a = New-ScheduledTaskAction -Execute 'C:\Python314\pythonw.exe' `
    -Argument "`"$here\repo_autopush.py`" run" -WorkingDirectory $here
$t = New-ScheduledTaskTrigger -Daily -At 05:10
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$p = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $name -Action $a -Trigger $t -Settings $s -Principal $p `
    -Description 'Sanitize projects and push to private GitHub repos, then stamp HEADs with OpenTimestamps.' -Force | Out-Null
Get-ScheduledTask -TaskName $name | Select-Object TaskName, State
