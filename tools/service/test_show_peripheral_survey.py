import datetime
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import show_peripheral_survey as survey


class SurveyPromptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = datetime.datetime(2026, 12, 10, 12, tzinfo=datetime.timezone.utc)
        self.open = {
            "status": "open",
            "assignment": {
                "survey_id": "a" * 32,
                "closes_at": (self.now + datetime.timedelta(days=1)).isoformat(),
            },
        }

    def test_offline_answer_is_retried_with_same_response_id(self):
        with patch.object(survey, "bridge", side_effect=[self.open, {"status": "retry"}]) as bridge, patch.object(survey, "ask", return_value="working"):
            survey.prompt(self.root, self.now)
            sent = bridge.call_args.args[0]
        self.assertEqual(sent["submit"]["monitor"], "working")
        self.assertNotIn("device_id", sent["submit"])
        self.assertTrue((self.root / "pending.json").exists())
        with patch.object(survey, "bridge", return_value={"status": "accepted"}) as bridge, patch.object(survey, "ask") as ask:
            survey.prompt(self.root, self.now)
            bridge.assert_called_once_with(sent)
            ask.assert_not_called()
        self.assertFalse((self.root / "pending.json").exists())

    def test_dismissed_survey_does_not_become_not_working(self):
        with patch.object(survey, "bridge", return_value=self.open) as bridge, patch.object(survey, "ask", return_value=None):
            survey.prompt(self.root, self.now)
            bridge.assert_called_once_with({})
        with patch.object(survey, "bridge", return_value=self.open), patch.object(survey, "ask") as ask:
            survey.prompt(self.root, self.now + datetime.timedelta(hours=1))
            ask.assert_not_called()
        self.assertFalse((self.root / "pending.json").exists())

    def test_headless_and_quiet_hours_never_contact_broker(self):
        with patch.object(survey, "interactive", return_value=False), patch.object(survey, "bridge") as bridge:
            survey.run(self.now)
            bridge.assert_not_called()
        with patch.object(survey, "interactive", return_value=True), patch.object(survey, "bridge") as bridge:
            survey.run(self.now.replace(hour=23))
            bridge.assert_not_called()

    def test_reported_problem_sends_observed_time_as_v2(self):
        answers = {"monitor": "not_working", "keyboard": "working", "mouse": "intermittent"}
        observed = {"monitor": "past_week", "mouse": ""}
        with patch.object(survey, "bridge", side_effect=[self.open, {"status": "accepted"}]) as bridge, \
                patch.object(survey, "ask", side_effect=lambda part: answers[part]), \
                patch.object(survey, "ask_observed", side_effect=lambda part: observed[part]) as when:
            survey.prompt(self.root, self.now, 12)
            sent = bridge.call_args.args[0]["submit"]
        self.assertEqual([c.args[0] for c in when.call_args_list], ["monitor", "mouse"])
        self.assertEqual(sent["schema_version"], "device-audit.peripheral-survey-submission.v2")
        self.assertEqual(sent["monitor_observed"], "past_week")
        self.assertNotIn("mouse_observed", sent)
        self.assertNotIn("keyboard_observed", sent)
        self.assertFalse((self.root / "pending.json").exists())

    def test_campaign_quiet_hours_and_defer_hours(self):
        self.open["assignment"].update({"quiet_from": 11, "quiet_until": 13, "defer_hours": 2})
        with patch.object(survey, "bridge", return_value=self.open), patch.object(survey, "ask") as ask:
            survey.prompt(self.root, self.now, 12)
            ask.assert_not_called()
        with patch.object(survey, "bridge", return_value=self.open), patch.object(survey, "ask", return_value=None):
            survey.prompt(self.root, self.now, 14)
        with patch.object(survey, "bridge", return_value=self.open), patch.object(survey, "ask") as ask:
            survey.prompt(self.root, self.now + datetime.timedelta(hours=1), 15)
            ask.assert_not_called()
        with patch.object(survey, "bridge", return_value=self.open), patch.object(survey, "ask", return_value="working") as ask:
            survey.prompt(self.root, self.now + datetime.timedelta(hours=3), 17)
            self.assertEqual(ask.call_count, 3)

    def test_cancelling_observed_question_defers(self):
        with patch.object(survey, "bridge", return_value=self.open) as bridge, \
                patch.object(survey, "ask", return_value="not_working"), patch.object(survey, "ask_observed", return_value=None):
            survey.prompt(self.root, self.now, 12)
            bridge.assert_called_once_with({})
        self.assertTrue((self.root / "deferred.json").exists())
        self.assertFalse((self.root / "pending.json").exists())


if __name__ == "__main__":
    unittest.main()
