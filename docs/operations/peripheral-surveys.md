# Peripheral surveys on enrolled desktops

Peripheral surveys are off until explicitly configured on enrolled Windows,
Linux, or macOS desktops. Headless machines do not show a popup. The service never shows a dialog in
Session 0. The prompt asks about monitor, keyboard and mouse, sends short
structured answers without a person's name, and lets the user defer for
12 hours. The logon task honors local quiet hours (20:00–08:00 by default);
a deferred survey or offline answer is retried at a subsequent eligible
check. The controller accepts one answer per device and cycle. On shared
workstations the first accepted response counts. Identical retries are safe.

## Windows

1. Apply controller database migrations. Using the release containing this
   change, enroll the Windows endpoint and verify its mesh delivery.
2. In the endpoint's protected service JSON, add
   `"peripheral_surveys": true`. Keep the existing identity, signing keys and
   config ACLs. Check the service configuration using the ordinary endpoint
   tooling and restart the service.
3. As an administrator on the endpoint, run `Install-PeripheralSurveyPrompt.ps1`
   from the same verified source distribution as
   `Show-PeripheralSurvey.ps1`. It registers a limited user-session logon task
   that checks every 15 minutes during the signed-in session and uses
   Windows PowerShell/WinForms. Follow organizational script signing
   policy; the installer does not weaken it. To remove the task and helper,
   rerun the installer with `-Remove`, then remove the service setting if
   survey IPC should also be disabled.
4. In the console, open **Peripheral surveys**, enter enrolled desktop
   device IDs, and choose the campaign duration. The task checks for a
   survey on the next eligible sign-in or periodic check. Only an admitted endpoint assigned
   to the campaign may submit. A survey is not proof of a physical defect.

The console shows response and nonresponse counts and each condition across
the latest 32 campaigns. The device Lifecycle view displays its latest
reported peripheral condition with a timestamp, so an administrator can
inspect and choose the appropriate repair or replacement. Self-reports do
not change sensor-based lifecycle decisions automatically.

The service uses a local-only, access-controlled named pipe. An interactive
user can submit survey answers for their machine but has no access to mesh
or signing credentials. No shell commands or file paths can be supplied to
the service through this protocol. Do not add privileged operations to it.


## Linux and macOS

Both use the same enrolled daemon and survey API. Do not make mesh or signing
keys readable by desktop users.

1. Run the enrolled agent's daemon as a protected service with root
   privileges. Create a dedicated non-root group for users allowed to answer
   on that device. Set `DEVICE_AUDIT_SURVEY_GROUP` to that group in the daemon's
   service environment, then restart the daemon. It exposes only the local
   group-restricted survey socket. Log out and back in after changing group
   membership.
2. Install the verified `tools/service/show_peripheral_survey.py` at
   `/opt/device-audit-survey/show_peripheral_survey.py` in a root-owned
   directory, readable by desktop users. The helper needs Python 3.10 or later.
   Linux additionally needs Zenity. On macOS it uses the current Aqua
   user's AppleScript UI; the usual macOS enrollment command does not
   install a long-running daemon. Configure that separately for the pilot.
3. Linux: install the supplied XDG autostart entry from `tools/service/desktop-survey`
   into a selected user's autostart directory (or managed desktop autostart).
   For desktops that start the systemd user `graphical-session.target`, also
   install `device-audit-peripheral-survey.{service,timer}` into
   `~/.config/systemd/user/` and run
   `systemctl --user daemon-reload` then
   `systemctl --user enable --now device-audit-peripheral-survey.timer`
   from the intended graphical session. These checks end with the graphical session.
   Remove the autostart entry and disable the user timer to opt out.
   macOS: install the supplied plist as a LaunchAgent (not LaunchDaemon).
   Set its first program argument to the absolute path to the supported Python
   interpreter if that path is different. Test one assignment before enabling
   more desktops; remove the autostart entry or LaunchAgent to disable the prompt.
4. Open a controller campaign containing these desktop devices. The Linux
   template checks at desktop login, and the optional Linux user timer and
   macOS LaunchAgent also check periodically in the signed-in Aqua session. Closing the prompt defers for
   12 hours. An answer saved while disconnected is retried on the next check
   while its campaign remains open.

The endpoint broker and the console are independently opt-in. A campaign
does not enroll a device, start processes remotely, or force an answer.
