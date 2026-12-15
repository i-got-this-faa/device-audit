# Peripheral Recommendations v1 Contract (`peripheral-recommendations-v1`)

`peripheral-recommendations-v1` defines the administrator review request and
the per-device peripheral view for issue `#379`. It covers the monitor,
keyboard and mouse that an endpoint user reports through the opt-in
user-session survey. Self-reports are never sensor evidence and never change
the telemetry-based lifecycle recommendation.

## Survey submission (endpoint to controller)

The user-session helper sends one of two submission versions through the
local endpoint broker. Neither carries a device ID or a person's name: the
controller takes the device from the authenticated, admitted mesh peer and
chooses the receive time.

- `device-audit.peripheral-survey-submission.v1`: `survey_id`,
  `response_id` (32 lowercase hex characters each) and `monitor`,
  `keyboard`, `mouse`, each one of `working`, `intermittent`, `not_working`,
  `not_present` or `not_sure`.
- `device-audit.peripheral-survey-submission.v2`: v1 plus optional
  `monitor_observed`, `keyboard_observed`, `mouse_observed`, each one of
  `today`, `past_week` or `longer`. A time is accepted only for
  `intermittent` or `not_working`. Helpers send v1 when no time was given so
  an older broker keeps accepting the answer.

One answer is stored per enrolled device and survey cycle. An exact retry
(same `response_id` and answers; the schema version is not compared) is
accepted without change. A different answer for the same cycle is rejected.

## Review request (`device-audit.peripheral-review.v1`)

`POST /console/api/peripheral-surveys/reviews`, fresh administrator session
with same-origin CSRF.

| Field | Rule |
| --- | --- |
| `schema_version` | `device-audit.peripheral-review.v1` |
| `device_id` | enrolled device ID, at most 128 characters |
| `survey_id` | 32 lowercase hex characters |
| `peripheral` | `monitor`, `keyboard` or `mouse` |
| `decision` | `repair`, `replace` or `no_fault_found` |

The reviewer is the console session's issuer and subject, never a body field.
Only a reported problem (`intermittent` or `not_working`) can be reviewed.
A review is immutable: an identical repeat returns 204, a different decision
returns 409.

## Recommendations (`device-audit.peripheral-recommendations.v1`)

`PeripheralRecommendationsV1` always lists `monitor`, `keyboard`, `mouse` in
that order. Each entry derives from the device's latest accepted response
and any review of that same response; a newer response supersedes older
reviews.

| `status` | `basis` | Meaning |
| --- | --- | --- |
| `unknown` | `no_report` | No answer from this device. Never treated as healthy. `reported_at` is `null`. |
| `reported_working` | `self_report` | The user said it works. Not verified. |
| `reported_not_present` | `self_report` | The user said it is not connected. |
| `unknown` | `self_report` | The user answered `not_sure`. |
| `review_required` | `self_report` | A reported problem awaiting administrator review. |
| `repair`, `replace`, `no_fault_found` | `administrator_review` | Reviewed decision. `reviewed_at` and `reported_at` are set. |

`reported_at` and `reviewed_at` are UTC timestamps or `null`; they are never
zero-filled. `observed` is present only when the user chose a time.
Only `repair` and `replace` are actionable, and both require a review.
