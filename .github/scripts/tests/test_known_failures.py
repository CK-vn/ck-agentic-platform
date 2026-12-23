import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import known_failures as kf

TODAY = dt.date(2027, 1, 1)
ENTRY = {
    "suite": "s", "test": "f::old", "message_contains": "boom", "reason": "r",
    "fix": "x", "owner": "o", "since": "2026-12-23", "expires": "2027-01-31",
}


def problems(ran, failed, code=1, today=TODAY, entries=(ENTRY,)):
    return kf.evaluate(list(entries), set(ran), failed, code, today)[0]


class Evaluate(unittest.TestCase):
    def test_exactly_the_known_failure_passes_and_is_reported(self):
        bad, tolerated = kf.evaluate([ENTRY], {"f::old", "f::a"}, {"f::old": "boom"}, 1, TODAY)
        self.assertEqual(bad, [])
        self.assertEqual(len(tolerated), 1)

    def test_a_new_failure_is_red_even_next_to_a_known_one(self):
        self.assertTrue(problems({"f::old", "f::a"}, {"f::old": "boom", "f::a": "x"}))

    def test_known_test_failing_for_another_reason_is_red(self):
        self.assertTrue(problems({"f::old"}, {"f::old": "different"}))

    def test_fixed_or_deleted_test_must_leave_the_list(self):
        self.assertIn("now passes", problems({"f::old"}, {}, 0)[0])
        self.assertIn("no longer exists", problems({"f::a"}, {}, 0)[0])

    def test_expiry(self):
        failed = {"f::old": "boom"}
        self.assertEqual(problems({"f::old"}, failed, today=dt.date(2027, 1, 31)), [])
        self.assertTrue(problems({"f::old"}, failed, today=dt.date(2027, 2, 1)))

    def test_runner_crash_or_empty_report_is_red(self):
        self.assertTrue(problems({"f::old"}, {"f::old": "boom"}, code=2))
        self.assertTrue(problems({"f::a"}, {}, code=1, entries=()))
        self.assertTrue(problems(set(), {}, code=0, entries=()))
        self.assertTrue(problems({"f::old"}, {"f::old": "boom"}, code=0))


class Files(unittest.TestCase):
    def test_reads_failures_and_collection_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp, "r.xml")
            report.write_text(
                '<testsuites><testsuite><testcase classname="a" name="ok"/>'
                '<testcase classname="a" name="bad"><failure message="m">t</failure></testcase>'
                '<testcase classname="" name="mod"><error message="c">d</error></testcase>'
                "</testsuite></testsuites>")
            ran, failed = kf.read_junit(report)
        self.assertEqual(ran, {"a::ok", "a::bad", "mod"})
        self.assertEqual(set(failed), {"a::bad", "mod"})

    def test_the_committed_list_is_well_formed_and_short_lived(self):
        for suite in ("frontend", "backend"):
            for entry in kf.load(kf.DEFAULT_LIST, suite):
                life = dt.date.fromisoformat(entry["expires"]) - dt.date.fromisoformat(entry["since"])
                self.assertLessEqual(life.days, 45, entry["test"])


if __name__ == "__main__":
    unittest.main()
