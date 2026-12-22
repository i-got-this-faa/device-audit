# Performance feedback v1

An administrator asks users to rate how their computer performs. These
messages travel only between an enrolled endpoint and the controller, on the
mesh route `/v1/performance-feedback`. The mesh peer identifies the device, so
neither message carries a device ID or a user name.

`GET` returns `device-audit.performance-feedback-asks.v1`: every question that
is open for this device, at most 20.

| Field | Meaning |
| --- | --- |
| `schedule_id` | 32 lowercase hex characters |
| `round` | 0 for the first round, then one more for each repeat |
| `closes_at` | UTC time after which the round takes no answer |
| `times` | up to 6 different `HH:MM` values on the endpoint's own clock |
| `now` | the administrator asked for the prompt directly |

The endpoint decides when to show a question, because only it knows its local
time:

- `now`: at any hour until `closes_at`.
- `times` present: within one hour after each time.
- `times` empty: from 08:00 to 20:00.

`POST` sends `device-audit.performance-feedback-answer.v1`:

| Field | Meaning |
| --- | --- |
| `schedule_id`, `round` | the question being answered |
| `answer_id` | 32 lowercase hex characters, reused when the same answer is retried |
| `rating` | 1 (very slow) to 5 (very fast) |
| `issue` | optional: `slow_start`, `slow_apps`, `freezes`, `heat_or_noise` or `network` |

There is no free text, so an answer cannot carry personal or confidential
words. The first accepted answer from a device counts for that round. A rating
is one person's opinion. It is not a measurement, is not signed evidence and
does not change a lifecycle decision.
