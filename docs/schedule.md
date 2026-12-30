# Run it on a schedule

`agentleak` reads logs on your own computer, so schedule the scan on that
computer. The examples below run `agentleak scan` once a day at 9am and save
the result in a report file in your home folder. Only you can read the report.

The scan exits with status `0` when it finds nothing, `1` when it finds
secrets and `2` when something goes wrong. Each example shows how you can
notice status `1` or `2` and where to read the report.

Do not schedule `agentleak fix`. It rewrites files and cannot be undone, so
read the report first and run `fix` yourself.

GitHub Actions is not used here: a GitHub runner does not have the logs on
your computer.

First, make sure this works in your terminal:

```sh
agentleak scan
```

## Linux (cron)

Create a small script, then add it to cron:

```sh
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/agentleak-daily" <<'EOF'
#!/bin/sh
umask 077
PATH="$HOME/.local/bin:$HOME/go/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin:$PATH"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"
report="$HOME/.agentleak-report.txt"
agentleak scan >"$report" 2>&1
status=$?
chmod 600 "$report"
if [ "$status" -eq 1 ]; then
  command -v notify-send >/dev/null && notify-send "agentleak" "Secrets found. See $report"
elif [ "$status" -eq 2 ]; then
  command -v notify-send >/dev/null && notify-send "agentleak" "The scan had an error. See $report"
fi
exit "$status"
EOF
chmod 700 "$HOME/.local/bin/agentleak-daily"
(crontab -l 2>/dev/null; echo "0 9 * * * $HOME/.local/bin/agentleak-daily") | crontab -
```

`umask 077` means the report is created so only you can read it, and
`chmod 600 "$report"` keeps it that way even if the report file already
existed with wider permissions. The script also adds `~/go/bin`
(`$HOME/go/bin`) and `/usr/local/bin` to `PATH`, because cron does not use
your terminal's `PATH` and `agentleak` is often installed in one of those
places. If `notify-send` is installed, you get a desktop notification when
the status is `1` or `2`. The notification can only appear while you are logged in to a desktop session; the report file is written either way. You can also check the report yourself:

```sh
cat ~/.agentleak-report.txt
```

To try the script now, run `~/.local/bin/agentleak-daily`, then `echo $?` to
see the exit status. Running the cron line twice adds the job twice, so check
with `crontab -l`.

To remove the job:

```sh
crontab -l | grep -v 'agentleak-daily' | crontab -
rm ~/.local/bin/agentleak-daily
```

## macOS (launchd)

Create the same kind of script, then tell launchd to run it every day:

```sh
mkdir -p "$HOME/.local/bin" "$HOME/Library/LaunchAgents"
cat > "$HOME/.local/bin/agentleak-daily" <<'EOF'
#!/bin/sh
umask 077
PATH="$HOME/.local/bin:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
report="$HOME/.agentleak-report.txt"
agentleak scan >"$report" 2>&1
status=$?
chmod 600 "$report"
if [ "$status" -eq 1 ]; then
  osascript -e 'display notification "Secrets found. See ~/.agentleak-report.txt" with title "agentleak"'
elif [ "$status" -eq 2 ]; then
  osascript -e 'display notification "The scan had an error. See ~/.agentleak-report.txt" with title "agentleak"'
fi
exit "$status"
EOF
chmod 700 "$HOME/.local/bin/agentleak-daily"
cat > "$HOME/Library/LaunchAgents/com.agentleak.daily.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.agentleak.daily</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>$HOME/.local/bin/agentleak-daily</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>9</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
</dict>
</plist>
EOF
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.agentleak.daily.plist"
```

The script adds `~/go/bin` (`$HOME/go/bin`) and `/usr/local/bin` to `PATH`,
because launchd does not use your terminal's `PATH` and `agentleak` is often
installed in one of those places. `chmod 600 "$report"` makes sure only you
can read the report, even if the report file already existed with wider
permissions.

If you run the setup again, the last line may fail with an error such as
`Bootstrap failed: 5: Input/output error`. That usually means the job is
already loaded. To load it again (for example after changing the plist),
remove it first with the `launchctl bootout` command under "To remove the
job" below, then run the `launchctl bootstrap` line again.

You get a notification when the status is `1` or `2`. The full report is in
`~/.agentleak-report.txt`, and only you can read it. To try the script now,
run `~/.local/bin/agentleak-daily`, then `echo $?`.

To remove the job:

```sh
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.agentleak.daily.plist"
rm "$HOME/Library/LaunchAgents/com.agentleak.daily.plist" ~/.local/bin/agentleak-daily
```

## Windows (Task Scheduler)

Open PowerShell and paste this. It creates a small script and a daily task:

```powershell
$script = Join-Path $HOME "agentleak-daily.ps1"
@'
$report = Join-Path $HOME ".agentleak-report.txt"
if (-not (Test-Path $report)) { New-Item -ItemType File -Path $report | Out-Null }
icacls $report /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
& agentleak scan *> $report
$status = $LASTEXITCODE
if ($status -eq 1) {
    Add-Content $report "`nagentleak found secrets. Read this report before running agentleak fix yourself."
} elseif ($status -eq 2) {
    Add-Content $report "`nThe scan had an error."
}
exit $status
'@ | Set-Content -Encoding UTF8 $script
icacls $script /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
$trigger = New-ScheduledTaskTrigger -Daily -At 9am
Register-ScheduledTask -TaskName "agentleak daily scan" -Action $action -Trigger $trigger -Description "Runs agentleak scan once a day" -Force
```

The `icacls` lines make the script and the report readable only by you. To
see how the last run went, check the task result: `1` means secrets were
found and `2` means an error.

```powershell
Get-ScheduledTaskInfo -TaskName "agentleak daily scan" | Select-Object LastRunTime, LastTaskResult
Get-Content (Join-Path $HOME ".agentleak-report.txt")
```

To try it now, run `Start-ScheduledTask -TaskName "agentleak daily scan"`,
then check the result as above.

To remove the job:

```powershell
Unregister-ScheduledTask -TaskName "agentleak daily scan" -Confirm:$false
Remove-Item (Join-Path $HOME "agentleak-daily.ps1")
```
