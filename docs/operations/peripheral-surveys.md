# Peripheral surveys on enrolled desktops

To ask how a computer performs instead, see [user feedback](user-feedback.md).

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
3. Setup already installs the prompt for signed-in users. For an endpoint
   that was installed by an older release, run
   `Install-PeripheralSurveyPrompt.ps1` as an administrator from the same
   verified source distribution as `Show-PeripheralSurvey.ps1`. It registers a
   limited user-session logon task that checks every 10 minutes. The task
   allows the local script for its own process only; a script policy set by
   the organization still applies. To remove the task and helper, rerun the
   installer with `-Remove`.
4. In the console, open **Peripheral surveys**, enter enrolled desktop
   device IDs, and choose the campaign duration. The task checks for a
   survey on the next eligible sign-in or periodic check. Only an admitted endpoint assigned
   to the campaign may submit. A survey is not proof of a physical defect.

The console shows response and nonresponse counts and each condition across
the latest 32 campaigns, plus a per-cycle trend of response rate and the
share of answering devices that reported a problem. Nonrespondents are
counted separately and never as working.

### Cadence, quiet hours and cooldown

One request can schedule up to 12 cycles (`cycles`), each `days` long and
starting every `interval_days` (at least `days`, at most 90). The first
cycle opens immediately; later ones show as scheduled. Optional campaign
quiet hours (`quiet_from`/`quiet_until`, endpoint-local hours) only add to the
endpoint's own 20:00–08:00 quiet hours. `defer_hours` (1–72, default 12) sets
how long "Ask later" or closing the prompt waits. `cooldown_days` (0–90)
hides a cycle from a device that answered any survey in that many days.

### Time noticed, reviews and lifecycle evidence

When a user reports "works sometimes" or "not working", the helper asks
when it was first noticed (today, past week, longer, or not sure). Answers
with a time use submission v2; other answers stay v1. See
[peripheral recommendations v1](../../packages/contracts/peripheral-recommendations-v1.md).

The device Lifecycle view shows the latest report, up to seven earlier
answers, and a status per peripheral. An administrator reviews a reported
problem as repair, replace or no fault found; the decision is immutable and
attributed to the console session. A peripheral with no report is
`unknown`, never healthy. Self-reports do not change sensor-based lifecycle
decisions.

### Support states

| Platform | State |
| --- | --- |
| Windows 10/11 desktop with the user logon task | Supported. Not end-to-end tested in CI here; Windows code is cross-compiled only. |
| Linux desktop with Zenity and the XDG autostart or user timer | Supported; helper unit-tested. |
| macOS Aqua session with the LaunchAgent | Supported; helper unit-tested. |
| Headless, server core, SSH-only or no interactive session | Unsupported: no prompt is shown and the device counts as no response. |
| Windows Session 0 / the service desktop | Unsupported by design: the service never prompts. |
| Shared workstations | First accepted answer per device and cycle counts; later users are not asked again for that cycle. |

The service uses a local-only, access-controlled named pipe. An interactive
user can submit survey answers for their machine but has no access to mesh
or signing credentials. No shell commands or file paths can be supplied to
the service through this protocol. Do not add privileged operations to it.


## Linux and macOS

Both use the same enrolled daemon and survey API. Do not make mesh or signing
keys readable by desktop users.

1. Run the enrolled agent's daemon as the installed service. On Linux the
   console's install command sets this up. Peripheral surveys are off by
   default: set `DEVICE_AUDIT_PERIPHERAL_SURVEYS=1` in the daemon's
   environment. On Linux run `sudo systemctl edit device-audit-endpoint`, add
   `Environment=DEVICE_AUDIT_PERIPHERAL_SURVEYS=1` under `[Service]`, and
   restart the service. The daemon's local socket serves only the user with
   the active desktop session: on Linux as logind reports it, on macOS the
   user at the console. No group membership is needed.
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
