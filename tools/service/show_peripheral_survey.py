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


def ask(part: str) -> str | None:
    if sys.platform == "darwin":
        # Only fixed questionnaire labels are interpolated, not user or
        # controller content. Cancellation exits without saving an answer.
        options = ", ".join(json.dumps(item) for item in OPTIONS)
        source = (
            f'choose from list {{{options}}} with title "Device Audit | Hardware check" '
            f'with prompt "How is the {part} working? Answers are linked to this device, not your name." '
            'default items {"Not sure"} OK button name "Continue" cancel button name "Ask later"'
        )
        argv = ["/usr/bin/osascript", "-e", source]
    else:
        argv = [
            "zenity", "--list", "--radiolist", "--title=Device Audit | Hardware check",
            f"--text=How is the {part} working? Answers are linked to this device, not your name.",
            "--column=Choose", "--column=Condition", "--ok-label=Continue", "--cancel-label=Ask later",
        ]
        for index, item in enumerate(OPTIONS):
            argv.extend(["TRUE" if index == 0 else "FALSE", item])
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return OPTIONS.get(result.stdout.strip()) if result.returncode == 0 else None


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
    if local_now.hour >= 20 or local_now.hour < 8 or not interactive():
        return
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "device-audit-survey"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / "prompt.lock").open("a") as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        prompt(state, local_now.astimezone(datetime.timezone.utc))


def prompt(state: Path, now: datetime.datetime) -> None:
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
    skip = read(deferred)
    if skip.get("survey_id") == survey_id and parse_time(skip["until"]) > now:
        return
    answers = {}
    for part in PARTS:
        value = ask(part)
        if value is None:
            save(deferred, {"survey_id": survey_id, "until": (now + datetime.timedelta(hours=12)).isoformat()})
            return
        answers[part] = value
    submit = {
        "schema_version": "device-audit.peripheral-survey-submission.v1",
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
