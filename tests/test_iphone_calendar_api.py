"""HTTP-level regression checks for private, rotated iPhone calendar capabilities."""
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@localhost/db")
os.environ.setdefault("JWT_SECRET", "test-secret-that-is-long-enough-for-tests-123")
os.environ.setdefault("OWNER_EMAIL", "unit-test@example.org")

from fastapi.testclient import TestClient
import main


class FakeCursor:
    def __init__(self, value=None):
        self.value = value

    def fetchone(self):
        return self.value


class FakeConnection:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        if "INSERT INTO private_calendar_tokens" in sql:
            user_id, digest = params
            self.store.tokens[user_id] = (digest, self.store.now)
            return FakeCursor((self.store.now,))
        if "SELECT created_at FROM private_calendar_tokens" in sql:
            value = self.store.tokens.get(params[0])
            return FakeCursor((value[1],) if value else None)
        if "DELETE FROM private_calendar_tokens" in sql:
            self.store.tokens.pop(params[0], None)
            return FakeCursor()
        if "SELECT d.data,d.updated_at FROM private_calendar_tokens" in sql:
            matching = any(digest == params[0] for digest, _ in self.store.tokens.values())
            return FakeCursor((self.store.data, self.store.now) if matching else None)
        raise AssertionError("Unexpected SQL: " + sql)


class Store:
    def __init__(self):
        self.tokens = {}
        self.now = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
        self.data = {"modules": [], "topics": [], "entries": [],
                     "study": {"tasks": [
                         {"id": "test1", "kind": "task", "title": "Abgabe",
                          "date": "2026-12-10", "time": ""}
                     ]}}

    def connect(self):
        return FakeConnection(self)


class IPhoneCalendarHttpTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.patcher = patch.object(main, "connect", self.store.connect)
        self.patcher.start()
        self.client = TestClient(main.app)
        main.app.dependency_overrides[main.auth] = lambda: 7

    def tearDown(self):
        main.app.dependency_overrides.clear()
        self.client.close()
        self.patcher.stop()

    def test_create_rotate_revoke_and_no_url_in_status(self):
        initial = self.client.get("/calendar/iphone")
        self.assertEqual(initial.status_code, 200)
        self.assertEqual(initial.json(), {"active": False, "created_at": None})

        created = self.client.post("/calendar/iphone")
        self.assertEqual(created.status_code, 200)
        first = created.json()["url"]
        self.assertTrue(first.startswith("https://studytracker-api-production-7134.up.railway.app/calendar/iphone/feed/"))
        self.assertTrue(first.endswith(".ics"))
        self.assertEqual(len(self.store.tokens), 1)
        self.assertNotIn(first.split("/")[-1][:-4], str(self.store.tokens))

        status = self.client.get("/calendar/iphone")
        self.assertTrue(status.json()["active"])
        self.assertNotIn("url", status.json())

        path = first.split(".app", 1)[1]
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/calendar", response.headers["content-type"])
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertIn("SUMMARY:Aufgabe: Abgabe", response.text)

        second = self.client.post("/calendar/iphone").json()["url"]
        self.assertNotEqual(first, second)
        self.assertEqual(self.client.get(path).status_code, 404)
        self.assertEqual(self.client.get(second.split(".app", 1)[1]).status_code, 200)

        revoked = self.client.delete("/calendar/iphone")
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(revoked.json(), {"active": False})
        self.assertEqual(self.client.get(second.split(".app", 1)[1]).status_code, 404)

    def test_invalid_token_and_login_required(self):
        self.assertEqual(self.client.get("/calendar/iphone/feed/bad.ics").status_code, 404)
        main.app.dependency_overrides.clear()
        self.assertEqual(self.client.get("/calendar/iphone").status_code, 401)
        self.assertEqual(self.client.post("/calendar/iphone").status_code, 401)
        self.assertEqual(self.client.delete("/calendar/iphone").status_code, 401)


if __name__ == "__main__":
    unittest.main()
