#!/usr/bin/env python3
"""Opt-in Linux/macOS desktop prompt. This process never reads agent keys."""
import contextlib
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid

PARTS = ("monitor", "keyboard", "mouse")
OPTIONS = {
    "Not sure": "not_sure",
    "Working": "working",
    "Works sometimes": "intermittent",
    "Not working": "not_working",
    "Not connected": "not_present",
}
# Asked only after a reported problem. "Not sure" sends no time.
OBSERVED = {
    "Not sure": "",
    "Today": "today",
    "In the past week": "past_week",
    "Longer than a week": "longer",
}
PROBLEMS = {"intermittent", "not_working"}
LOCAL_QUIET = (20, 8)


def quiet(hour: int, start: int, end: int) -> bool:
    if start == end:
        return False
    return start <= hour < end if start < end else hour >= start or hour < end


def interactive() -> bool:
    if os.getuid() == 0:
        return False
    if sys.platform == "darwin":
        try:
            return os.stat("/dev/console").st_uid == os.getuid()
        except OSError:
            return False
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and bool(shutil.which("zenity"))


def bridge(data: dict) -> dict:
    path = "/var/run/device-audit-survey/submit.sock" if sys.platform == "darwin" else "/run/device-audit-survey/submit.sock"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(9)
            client.connect(path)
            client.sendall(json.dumps(data, separators=(",", ":")).encode() + b"\n")
            with client.makefile("rb") as replies:
                line = replies.readline(2049)
        if not line or len(line) > 2048:
            return {}
        decoded = json.loads(line)
        return decoded if isinstance(decoded, dict) else {}
    except (OSError, ValueError):
        return {}


def choose(title: str, question: str, options: dict) -> str | None:
    if sys.platform == "darwin":
        # Only fixed questionnaire labels are interpolated, not user or
        # controller content. Cancellation exits without saving an answer.
        items = ", ".join(json.dumps(item) for item in options)
        source = (
            f'choose from list {{{items}}} with title "Device Audit | Hardware check" '
            f'with prompt "{question} Answers are linked to this device, not your name." '
            'default items {"Not sure"} OK button name "Continue" cancel button name "Ask later"'
        )
        argv = ["/usr/bin/osascript", "-e", source]
    else:
        argv = [
            "zenity", "--list", "--radiolist", f"--title={title}",
            f"--text={question} Answers are linked to this device, not your name.",
            "--column=Choose", "--column=Answer", "--ok-label=Continue", "--cancel-label=Ask later",
        ]
        for index, item in enumerate(options):
            argv.extend(["TRUE" if index == 0 else "FALSE", item])
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return options.get(result.stdout.strip()) if result.returncode == 0 else None


def ask(part: str) -> str | None:
    return choose("Device Audit | Hardware check", f"How is the {part} working?", OPTIONS)


def ask_observed(part: str) -> str | None:
    return choose("Device Audit | Hardware check", f"When did you first notice the {part} problem?", OBSERVED)


def save(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as entry:
        try:
            json.dump(value, entry)
            entry.flush()
            os.replace(entry.name, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(entry.name)


def read(path: Path) -> dict:
    try:
        with path.open() as entry:
            data = json.loads(entry.read(4097))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def parse_time(value: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def run(local_now: datetime.datetime | None = None) -> None:
    local_now = local_now or datetime.datetime.now().astimezone()
    # The endpoint's local quiet hours apply before any broker contact; a
    # campaign's quiet hours can only add to them.
    if quiet(local_now.hour, *LOCAL_QUIET) or not interactive():
        return
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "device-audit-survey"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / "prompt.lock").open("a") as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        prompt(state, local_now.astimezone(datetime.timezone.utc), local_now.hour)


def prompt(state: Path, now: datetime.datetime, local_hour: int | None = None) -> None:
    if local_hour is None:
        local_hour = now.astimezone().hour
    pending, deferred = state / "pending.json", state / "deferred.json"
    prior = read(pending)
    if prior:
        if parse_time(prior["closes_at"]) <= now:
            pending.unlink(missing_ok=True)
        else:
            if bridge({"submit": prior["submit"]}).get("status") in {"accepted", "unavailable", "invalid"}:
                pending.unlink(missing_ok=True)
            return

    reply = bridge({})
    if reply.get("status") != "open":
        return
    assignment = reply["assignment"]
    survey_id = assignment["survey_id"]
    if not re.fullmatch(r"[0-9a-f]{32}", survey_id) or parse_time(assignment["closes_at"]) <= now:
        return
    start, end = assignment.get("quiet_from"), assignment.get("quiet_until")
    if isinstance(start, int) and isinstance(end, int) and quiet(local_hour, start, end):
        return
    skip = read(deferred)
    if skip.get("survey_id") == survey_id and parse_time(skip["until"]) > now:
        return
    defer_hours = assignment.get("defer_hours")
    if not isinstance(defer_hours, int) or not 1 <= defer_hours <= 72:
        defer_hours = 12
    answers = {}
    for part in PARTS:
        value = ask(part)
        if value in PROBLEMS:
            observed = ask_observed(part)
            if observed:
                answers[f"{part}_observed"] = observed
            elif observed is None:
                value = None
        if value is None:
            save(deferred, {"survey_id": survey_id, "until": (now + datetime.timedelta(hours=defer_hours)).isoformat()})
            return
        answers[part] = value
    version = "v2" if any(key.endswith("_observed") for key in answers) else "v1"
    submit = {
        "schema_version": f"device-audit.peripheral-survey-submission.{version}",
        "survey_id": survey_id, "response_id": uuid.uuid4().hex, **answers,
    }
    save(pending, {"closes_at": assignment["closes_at"], "submit": submit})
    if bridge({"submit": submit}).get("status") in {"accepted", "unavailable", "invalid"}:
        pending.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        run()
    except (KeyError, OSError, TypeError, ValueError):
        # A broken local preference or unavailable controller must not
        # interrupt logon or launch the prompt repeatedly.
        pass
