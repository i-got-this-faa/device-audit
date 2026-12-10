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
