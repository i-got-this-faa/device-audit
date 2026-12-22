# User feedback

Ask the people who use enrolled computers how well they perform. Each answer
is one rating from **Very slow** to **Very fast** and, for a rating of
**Okay** or lower, an optional reason. Answers are linked to the computer, not
to a person.

## Ask

Open **Insights > User feedback** as an administrator.

- **Now, once** asks at the next check, at any hour, until the number of hours
  you set has passed.
- **On a schedule** asks every 1 to 90 days. Add up to six times of day to
  choose when. Each computer uses its own clock, and the question appears
  within an hour after the time. Without a time, it appears between 08:00
  and 20:00.

Choose all devices, including ones enrolled later, or up to 100 selected
devices. A deployment can hold 20 active questions. **Stop** ends a question
and keeps its answers.

Only the first answer from a computer counts in each round.

## What users see

| Platform | Prompt | Check interval |
| --- | --- | --- |
| Windows | A small window in the lower right corner. It takes no focus and does not appear over a full-screen program, a presentation or a locked session. | 10 minutes |
| Linux | A desktop notification with **Rate** and **Not now**. The rating window opens only after **Rate**. Without notification actions, the window opens directly. | 5 minutes |
| macOS | No prompt yet. | |

Only one user at a time is asked on a shared computer.

**Not now**, closing the prompt and leaving it unanswered all wait 4 hours. If
the computer is offline, the agent keeps the answer in memory and tries to
send it every 5 minutes. A restart of the agent before then loses it, and the
question can appear again.

## Requirements

- Windows: installed or repaired with a Setup from this release or later. The
  scheduled task is `DeviceAuditPeripheralSurvey`.
- Linux: installed or updated with the console's install command, `systemd`
  user sessions, and `zenity` or `kdialog`. A `notify-send` with `--action`
  support adds the notification. The timer is `device-audit-prompt.timer` in the user's
  systemd instance.
- A user who is signed in to a desktop. On Linux this must be the active
  session on the computer's own screen; an SSH or background session is not
  enough. A server without a desktop is never asked and counts as not
  answered.

If no prompt appears on Linux, run this as the desktop user:

```sh
systemctl --user status device-audit-prompt.timer
journalctl --user -u device-audit-prompt.service
```

On Windows, check the task's last result in Task Scheduler. An organization
policy that blocks PowerShell scripts, or puts them in Constrained Language
Mode with AppLocker or App Control, also blocks the prompt.

## Read the results

The page compares the last 30 days with the 30 days before. It lists models
and the 200 lowest rated devices. Compare a low rating with the device's own
measurements before you act on it. A few answers for a model are not a trend.
