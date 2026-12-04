import unittest
from datetime import datetime, timezone

from ical_export import make_calendar

STAMP = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def unfolded(text):
    return text.replace("\r\n ", "").replace("\r\n\t", "")


def sample():
    return {
        "modules": [{"id": "m1", "name": "Technische Mechanik"}],
        "entries": [{"id": "learn1", "date": "2026-12-04", "minutes": 45}],
        "study": {
            "events": [{"name": "Vorlesung aus THM", "date": "2026-12-04"}],
            "tasks": [
                {"id": "todo", "kind": "task", "title": "Arbeitsblatt 4",
                 "date": "2026-12-06", "time": "", "moduleId": "m1",
                 "priority": "high", "note": "Seite 4, Aufgabe 3; wichtig\nAbgabe"},
                {"id": "exam", "kind": "exam", "title": "TM1 Klausur",
                 "date": "2026-12-10", "time": "08:00", "minutes": 120,
                 "moduleId": "m1"},
                {"id": "planned", "kind": "study", "title": "Prüfung lernen",
                 "date": "2026-12-10", "time": "12:00", "minutes": 90},
                {"id": "completed", "kind": "task", "title": "Erledigt",
                 "date": "2026-12-10", "done": True},
                {"id": "malformed", "kind": "study", "title": "Falsches Datum",
                 "date": "nicht-datum"},
            ],
            "termPlans": {
                "ss-2027": {
                    "tasks": [{"id": "next-term", "kind": "study", "title": "CAD lernen",
                               "date": "2027-05-01", "time": "10:00", "minutes": 60}]
                }
            },
        },
    }


class IPhoneCalendarExportTests(unittest.TestCase):
    def test_only_open_tasks_exams_and_planned_blocks_across_semesters(self):
        data = unfolded(make_calendar(sample(), STAMP))
        self.assertEqual(data.count("BEGIN:VEVENT"), 4)
        for label in ("Aufgabe: Arbeitsblatt 4", "Prüfung: TM1 Klausur",
                      "Lernblock: Prüfung lernen", "Lernblock: CAD lernen"):
            self.assertIn(label, data)
        for excluded in ("Erledigt", "Vorlesung aus THM", "learn1", "Falsches Datum"):
            self.assertNotIn(excluded, data)
        self.assertTrue(data.endswith("END:VCALENDAR\r\n"))
        self.assertIn("VERSION:2.0", data)
        self.assertIn("CALSCALE:GREGORIAN", data)

    def test_all_day_and_utc_timed_events_berlin_timezone(self):
        data = unfolded(make_calendar(sample(), STAMP))
        self.assertIn("DTSTART;VALUE=DATE:20261206", data)
        self.assertIn("DTEND;VALUE=DATE:20261207", data)
        self.assertIn("DTSTART:20261210T070000Z", data)
        self.assertIn("DTEND:20261210T090000Z", data)
        self.assertIn("DTSTART:20261210T110000Z", data)
        self.assertIn("DTEND:20261210T123000Z", data)

    def test_timezone_dst_changes_and_stable_uid(self):
        data = sample()
        data["study"]["tasks"][1]["date"] = "2027-04-04"
        text = unfolded(make_calendar(data, STAMP))
        self.assertIn("DTSTART:20270404T060000Z", text)
        data["study"]["tasks"][1]["title"] = "Verschobene Prüfung"
        changed = unfolded(make_calendar(data, STAMP))
        def ids(ics):
            return sorted(x for x in ics.split("\r\n") if x.startswith("UID:"))
        self.assertEqual(ids(text), ids(changed))
        self.assertIn("LAST-MODIFIED:20261204T120000Z", changed)

    def test_user_fields_are_escaped_and_not_injectable(self):
        data = sample()
        data["study"]["tasks"][0]["title"] = "Name\nBEGIN:VFREEBUSY"
        cal = make_calendar(data, STAMP)
        plain = unfolded(cal)
        self.assertNotIn("\r\nBEGIN:VFREEBUSY\r\n", plain)
        self.assertIn(r"Name\nBEGIN:VFREEBUSY", plain)
        self.assertIn(r"Seite 4\, Aufgabe 3\; wichtig\nAbgabe", plain)

    def test_lines_fold_at_75_utf8_octets_without_corrupting_umlauts(self):
        data = sample()
        data["study"]["tasks"][0]["title"] = "Überprüfung " * 14
        cal = make_calendar(data, STAMP)
        for line in cal.split("\r\n"):
            if line:
                self.assertLessEqual(len(line.encode("utf-8")), 75)
        self.assertIn("Überprüfung", unfolded(cal))

    def test_invalid_records_are_ignored_and_empty_feed_is_valid(self):
        self.assertEqual(make_calendar({"study": {"tasks": []}}, STAMP).count("BEGIN:VEVENT"), 0)
        data = sample()
        data["study"]["tasks"].append({"id": "n", "kind": "other", "title": "Ignoriert",
                                       "date": "2027-01-03"})
        self.assertNotIn("Ignoriert", make_calendar(data, STAMP))

    def test_output_is_deterministic_for_same_revision(self):
        data = sample()
        self.assertEqual(make_calendar(data, STAMP), make_calendar(data, STAMP))

    def test_maximum_event_limit_is_enforced(self):
        data = {"study": {"tasks": [
            {"id": str(i), "kind": "task", "date": "2027-05-01", "title": "A"}
            for i in range(2501)
        ]}}
        with self.assertRaises(ValueError):
            make_calendar(data, STAMP)


if __name__ == "__main__":
    unittest.main()
