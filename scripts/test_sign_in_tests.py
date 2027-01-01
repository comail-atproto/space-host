"""Use small Git histories to check that a new sign-in path needs a test."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_in_tests

LIVE = "Adds a page.\n\nSign-in test: Relay's sign-in check opens it on production."


class SignInTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        self.git("init", "-qb", "main")
        self.base = self.commit({"server.go": 'mux.Handle("GET /oauth/steady/callback", h)\n'})

    def git(self, *args):
        settings = ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false"]
        return subprocess.check_output(["git", *settings, *args], text=True).strip()

    def commit(self, files):
        for name, text in files.items():
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "change")
        return self.git("rev-parse", "HEAD")

    def check(self, head, body=LIVE, base=None):
        with contextlib.redirect_stderr(io.StringIO()) as self.message:
            return sign_in_tests.check(base or self.base, head, body)

    def test_new_path_needs_a_test_and_a_live_check(self):
        for number, line in enumerate((
            'CallbackURL: origin + "/oauth/notes/callback/" + profile,',
            'mux.Handle("POST /notes/connect", h)',
            'if strings.HasPrefix(path, "/notes/{kind}/login") {',
        )):
            with self.subTest(line):
                self.git("checkout", "-qB", f"change{number}", self.base)
                self.assertEqual(self.check(self.commit({"notes.go": line + "\n"})), 1)
                self.assertIn("(no test names it)", self.message.getvalue())
                head = self.commit({"notes_test.go": line.replace("{kind}", "work") + "\n"})
                self.assertEqual(self.check(head), 0)
                for body in ("", "Adds a page.", "Sign-in test:", "Sign-in test:\n\n## Deployment impact"):
                    self.assertEqual(self.check(head, body), 1)
                self.assertNotIn("no test names it", self.message.getvalue())

    def test_a_test_of_a_longer_path_does_not_count(self):
        head = self.commit({"notes.go": '"/notes/connect"\n', "notes_test.go": '"/notes/connect/later"\n'})
        self.assertEqual(self.check(head), 1)

    def test_other_changes_need_nothing(self):
        head = self.commit({
            "server.go": 'mux.Handle("GET /oauth/steady/callback", newer)\n',
            "events.go": 'mux.Handle("GET /calendar/events", h)\n',
            "sync.go": 'post(origin+"/xrpc/com.atproto.space.authorizeSpaceSync")\n',
            "docs/login.md": "Open `/new/login`.\n",
            "server_test.go": 'get("/made-up/login")\n',
        })
        self.assertEqual(self.check(head, ""), 0)

    def test_work_already_on_main_is_not_blamed(self):
        self.git("checkout", "-qb", "change")
        head = self.commit({"other.go": "package other\n"})
        self.git("checkout", "-q", "main")
        main = self.commit({"notes.go": '"/notes/connect"\n'})
        self.assertEqual(self.check(head, "", base=main), 0)


if __name__ == "__main__":
    unittest.main()
