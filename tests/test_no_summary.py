import unittest
from pathlib import Path

from conftest import ROOT  # noqa: F401


class TestNoSummary(unittest.TestCase):
    def test_no_ai_summarize_in_pipeline(self):
        text = (ROOT / "core" / "pipeline.py").read_text()
        self.assertNotIn("ai_summarize", text)
        self.assertNotIn("GEMINI_SUMMARY_PER_RUN", text)

    def test_run_pipeline_does_not_call_summaries(self):
        # Historical ai_summary *fields* are preserved, but no summary
        # generation function may be invoked from the pipeline path.
        text = (ROOT / "core" / "pipeline.py").read_text()
        run = text[text.index("def run_pipeline():"):]
        self.assertNotIn("ai_summarize(", run)
        self.assertNotIn("GEMINI_SUMMARY", run)

    def test_workflow_has_no_summary_config(self):
        text = (ROOT / ".github" / "workflows" / "update.yml").read_text()
        self.assertNotIn("GEMINI_SUMMARY_PER_RUN", text)
        self.assertNotIn("summaries will be skipped", text)


if __name__ == "__main__":
    unittest.main()
