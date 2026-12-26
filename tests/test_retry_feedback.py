"""Retry feedback (issue #69): engine contract, migration + static UI markers."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("MATHQUEST_DB", os.path.join(tempfile.mkdtemp(prefix="mqtest-"), "test.db"))
os.environ.setdefault("MATHQUEST_MATRIX_ENABLED", "0")

from app import auth, db, engine, hints, mistakes  # noqa: E402

STATIC = os.path.join(ROOT, "app", "static")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class RetryEngineTests(unittest.TestCase):
    def setUp(self):
        db.init_db()

    def test_retry_then_final_answer_flow(self):
        uname = "rhint" + uuid.uuid4().hex[:6]
        uid = auth.register(uname, "geheim")
        state = engine.daily_state(uid)
        warmup = state["lessons"][0]
        self.assertEqual(warmup["kind"], "warmup")
        first = engine.lesson_tasks(warmup["id"])[0]
        self.assertEqual(first["attempts"], 0)
        self.assertNotIn("hint", first)

        res = engine.submit_answer(uid, warmup["id"], "999999")
        self.assertTrue(res["retry"])
        self.assertFalse(res["correct"])
        self.assertIsNone(res["expected"])
        self.assertIsInstance(res["hint"], dict)
        self.assertTrue(res["hint"]["text"])
        self.assertTrue(res["hint_category"])
        self.assertEqual(res["hint_category"], res["hint"]["category"])
        self.assertTrue(res["explanation"])

        tasks = engine.lesson_tasks(warmup["id"])
        self.assertEqual(tasks[0]["attempts"], 1)
        self.assertFalse(tasks[0]["answered"])
        self.assertIsInstance(tasks[0]["hint"], dict)
        self.assertTrue(tasks[0]["hint"]["text"])
        self.assertEqual(tasks[1]["attempts"], 0)
        self.assertNotIn("hint", tasks[1])
        # the hint never reveals the answer value
        raw = db.one("SELECT * FROM tasks WHERE lesson_id=? AND seq=1", (warmup["id"],))
        self.assertNotIn(str(raw["answer"]), tasks[0]["hint"]["text"])

        res2 = engine.submit_answer(uid, warmup["id"], "999999")
        self.assertFalse(res2["retry"])
        self.assertFalse(res2["correct"])
        self.assertEqual(res2["expected"], str(raw["answer"]))
        self.assertTrue(res2["explanation"])
        self.assertTrue(res2["hint_category"])

        row = db.one(
            "SELECT * FROM mistakes WHERE user_id=? AND prompt=? AND answer=?",
            (uid, tasks[0]["prompt"], str(raw["answer"])),
        )
        self.assertIsNotNone(row, "final wrong answer must land in the mistake notebook")
        self.assertEqual(row["hint_category"], res2["hint_category"])
        self.assertEqual(res2["hint_category"], hints.for_task(
            dict(raw) | {"prompt": tasks[0]["prompt"]}, lesson_kind="warmup")["category"])

    def test_mistakes_schema_migrates_legacy_table(self):
        old_path = db.DB_PATH
        old_conn = getattr(db._local, "conn", None)
        try:
            path = os.path.join(tempfile.mkdtemp(prefix="mqlegacy-"), "legacy.db")
            raw = sqlite3.connect(path)
            raw.execute(
                "CREATE TABLE mistakes ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, prompt TEXT NOT NULL, "
                "answer TEXT NOT NULL, kind TEXT NOT NULL, meta TEXT NOT NULL DEFAULT '{}', "
                "explanation TEXT NOT NULL DEFAULT '', level INTEGER NOT NULL DEFAULT 1, topic TEXT, "
                "why TEXT, box INTEGER NOT NULL DEFAULT 0, first_wrong_at INTEGER NOT NULL, "
                "due_at INTEGER NOT NULL, last_attempt_at INTEGER, cleared INTEGER NOT NULL DEFAULT 0, "
                "UNIQUE(user_id, prompt, answer))"
            )
            raw.commit()
            raw.close()
            db.DB_PATH = path
            db._local.conn = None
            mistakes.ensure_schema()
            mistakes.ensure_schema()  # idempotent
            cols = {r[1] for r in db.connect().execute("PRAGMA table_info(mistakes)").fetchall()}
            self.assertIn("hint_category", cols)
            mid = mistakes.record(
                7, {"prompt": "47 + 38", "answer": "85", "kind": "int", "meta": {}, "explanation": ""},
                topic="arithmetic", why="test", hint_category="carry",
            )
            row = db.one("SELECT hint_category FROM mistakes WHERE id=?", (mid,))
            self.assertEqual(row["hint_category"], "carry")
        finally:
            try:
                db.connect().close()
            except Exception:  # noqa: BLE001
                pass
            db._local.conn = old_conn
            db.DB_PATH = old_path


class RetryStaticTests(unittest.TestCase):
    def test_index_html_retry_markers(self):
        html = _read("app", "static", "index.html")
        for marker in ("retry-feedback", "retry-hint", "data-hint-category", "submit-${lesson.id}",
                       "function focusRetry", "if (res.retry) focusRetry(lessonId)",
                       'role="status" aria-live="polite"', "Noch nicht ganz.",
                       "Versuch es nochmal – du hast noch einen Versuch.",
                       "Noch nicht ganz – schau dir den Hinweis an."):
            self.assertIn(marker, html, marker)
        # the retry branch must be checked before any expected-answer message
        retry_branch = html.index("else if (res.retry)")
        expected_branch = html.index('Richtig wäre: " + expected')
        self.assertLess(retry_branch, expected_branch)
        self.assertIn("const expected = (res.expected != null && res.expected !== \"\")", html)
        # the unguarded interpolation of null is gone
        self.assertNotIn('"Richtig wäre: " + res.expected', html)
        self.assertNotIn("Richtig wäre: null", html)
        # open task with attempts renders invalid input + hint box
        self.assertIn('class="${retry ? "invalid" : ""}"', html)
        self.assertIn('id="submit-${lesson.id}"', html)
        self.assertIn("btn.classList.add(\"shake\")", html)
        self.assertIn("animationend", html)
        self.assertIn("scrollIntoView({ block: \"center\", behavior: \"smooth\" })", html)
        self.assertIn("input.select()", html)
        self.assertIn('((t.attempts || 0) > 0 ? "miss" : "")', html)

    def test_css_retry_markers(self):
        css = _read("app", "static", "app.css")
        for marker in ("@keyframes shake-x", ".shake", ".retry-feedback", ".retry-hint",
                       "input.invalid", "--bad", "prefers-reduced-motion", ".shake { animation: none; }"):
            self.assertIn(marker, css, marker)

    def test_version_and_service_worker(self):
        self.assertIn("eulerquest-shell-v16", _read("app", "static", "sw.js"))
        self.assertIn('SERVER_VERSION = "0.23.0"', _read("app", "server.py"))
        self.assertIn('__version__ = "0.23.0"', _read("app", "__init__.py"))
        self.assertIn("eulerquest:0.23.0", _read("docker-compose.yml"))
        self.assertIn('version: "0.23.0"', _read("ha-addon", "eulerquest", "config.yaml"))

    def test_inline_js_and_service_worker_parse(self):
        if not shutil.which("node"):
            self.skipTest("node not installed")
        html = _read("app", "static", "index.html")
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S)
        self.assertTrue(scripts)
        workdir = tempfile.mkdtemp(prefix="mqjscheck-")
        for idx, script in enumerate(scripts):
            path = os.path.join(workdir, "inline%d.js" % idx)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(script)
            proc = subprocess.run(["node", "--check", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        proc = subprocess.run(["node", "--check", os.path.join(STATIC, "sw.js")],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        # admin.html inline script must stay valid too (shared CSS)
        admin = _read("app", "static", "admin.html")
        admin_scripts = re.findall(r"<script[^>]*>(.*?)</script>", admin, re.S)
        for idx, script in enumerate(admin_scripts):
            if not script.strip():
                continue
            path = os.path.join(workdir, "admin%d.js" % idx)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(script)
            proc = subprocess.run(["node", "--check", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])


if __name__ == "__main__":
    unittest.main(verbosity=2)
