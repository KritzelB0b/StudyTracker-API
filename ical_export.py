"""Read-only, private iCalendar export of planned StudyTracker tasks.

The caller handles authentication and token rotation. This module is deliberately
pure: it does not fetch external URLs or use public/visitor privacy preferences.
"""
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
import re
from zoneinfo import ZoneInfo

LOCAL_ZONE = ZoneInfo("Europe/Berlin")
MAX_ITEMS = 2500
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_PATTERN = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
KINDS = {"task": "Aufgabe", "study": "Lernblock", "exam": "Prüfung"}
PRIORITIES = {"high": "Hoch", "normal": "Normal", "low": "Niedrig"}


def _escape(value):
    """RFC 5545 TEXT escaping. Never let a user-controlled newline add properties."""
    value = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    return (value.replace("\\", "\\\\").replace("\n", "\\n")
            .replace(";", "\\;").replace(",", "\\,"))


def _fold(line):
    """Fold content at 75 UTF-8 octets without splitting code points."""
    lines = []
    part = ""
    for char in line:
        next_part = part + char
        if len(next_part.encode("utf-8")) > 75:
            if not part:
                raise ValueError("Invalid calendar line.")
            lines.append(part)
            part = " " + char
        else:
            part = next_part
    lines.append(part)
    return "\r\n".join(lines)


def _stamp(value):
    if not isinstance(value, datetime):
        value = datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _tasks(data):
    study = data.get("study") if isinstance(data, dict) else None
    if not isinstance(study, dict):
        return []
    sources = [("ws-2026", study.get("tasks", []))]
    term_plans = study.get("termPlans")
    if isinstance(term_plans, dict):
        for term, plan in term_plans.items():
            if isinstance(plan, dict) and term != "ws-2026":
                sources.append((str(term)[:64], plan.get("tasks", [])))
    items = []
    seen = set()
    for term, tasks in sources:
        if not isinstance(tasks, list):
            continue
        for task in tasks:
            if not isinstance(task, dict) or task.get("done") is True:
                continue
            kind = task.get("kind")
            if kind not in KINDS:
                continue
            try:
                when = str(task.get("date", ""))
                if not DATE_PATTERN.fullmatch(when):
                    continue
                actual_date = date.fromisoformat(when)
            except ValueError:
                continue
            title = str(task.get("title", "")).strip()[:140]
            if not title:
                continue
            task_id = str(task.get("id", ""))[:128]
            # Do not generate unstable UIDs for missing identifiers.
            if not task_id:
                continue
            key = (term, task_id)
            if key in seen:
                continue
            seen.add(key)
            items.append((term, task_id, actual_date, task, title))
            if len(items) > MAX_ITEMS:
                raise ValueError("Zu viele geplante Termine für den Kalenderexport.")
    return sorted(items, key=lambda x: (x[2], str(x[3].get("time", "")), x[0], x[1]))


def make_calendar(data, updated_at=None):
    """Return UTF-8 RFC 5545 VCALENDAR, only planned records, never learning logs."""
    stamp = _stamp(updated_at)
    modules = {}
    if isinstance(data, dict) and isinstance(data.get("modules"), list):
        for mod in data["modules"]:
            if isinstance(mod, dict) and mod.get("id") is not None:
                modules[str(mod["id"])] = str(mod.get("name", "")).strip()[:100]
    lines = [
        "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//StudyTracker//Private Learning Calendar//DE",
        "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
        "X-WR-CALNAME:" + _escape("StudyTracker – Lernen & Aufgaben"),
        "X-WR-CALDESC:" + _escape("Private geplante Aufgaben, Prüfungen und Lernblöcke"),
        "X-WR-TIMEZONE:Europe/Berlin",
        "REFRESH-INTERVAL;VALUE=DURATION:PT1H",
    ]
    for term, task_id, day, task, title in _tasks(data):
        kind = task["kind"]
        uid = sha256((term + "\x00" + task_id).encode("utf-8")).hexdigest()[:40]
        summary = f"{KINDS[kind]}: {title}"
        raw_time = str(task.get("time", ""))
        note = str(task.get("note", "")).strip()[:600]
        module = modules.get(str(task.get("moduleId", "")), "")
        priority = PRIORITIES.get(task.get("priority"), "Normal")
        descriptions = [x for x in [module and "Modul: " + module,
                                    kind == "task" and "Priorität: " + priority,
                                    note] if x]
        lines.extend([
            "BEGIN:VEVENT", "UID:" + uid + "@studytracker.local",
            "DTSTAMP:" + stamp, "LAST-MODIFIED:" + stamp,
            "SUMMARY:" + _escape(summary),
            "DESCRIPTION:" + _escape("\n".join(descriptions)),
        ])
        if TIME_PATTERN.fullmatch(raw_time):
            h, m = map(int, raw_time.split(":"))
            start = datetime(day.year, day.month, day.day, h, m, tzinfo=LOCAL_ZONE)
            try:
                minutes = int(task.get("minutes", 0))
            except (TypeError, ValueError, OverflowError):
                minutes = 0
            minutes = minutes if 1 <= minutes <= 1440 else 60
            end = start + timedelta(minutes=minutes)
            lines.extend([
                "DTSTART:" + start.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                "DTEND:" + end.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            ])
        else:
            lines.extend([
                "DTSTART;VALUE=DATE:" + day.strftime("%Y%m%d"),
                "DTEND;VALUE=DATE:" + (day + timedelta(days=1)).strftime("%Y%m%d"),
            ])
        lines.append("END:VEVENT")
    lines.append("END:VCALENDAR")
    return "\r\n".join(_fold(line) for line in lines) + "\r\n"
