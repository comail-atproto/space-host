"""Exercise archive permission checks with GNU and BSD stat behavior."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("archive-stalwart.sh")
STAT = """#!/usr/bin/env python3
import os
import sys

option, format, path = sys.argv[1:]
if option != ('-c' if os.environ['STAT_STYLE'] == 'gnu' else '-f'):
    if os.environ['STAT_STYLE'] == 'gnu':
        print('File system information written before the GNU stat error')
    sys.exit(1)
info = os.stat(path)
print(info.st_uid if format == '%u' else oct(info.st_mode & 0o777)[2:])
"""
VANDELAY = """#!/usr/bin/env python3
import sys
from pathlib import Path
Path(sys.argv[-1]).write_bytes(b'synthetic archive')
"""


class ArchiveTests(unittest.TestCase):
    def run_archive(self, root, style, password_file=False, parent_mode=0o700):
        binaries = root / "bin"
        binaries.mkdir()
        for name, source in (("stat", STAT), ("vandelay", VANDELAY)):
            executable = binaries / name
            executable.write_text(source)
            executable.chmod(0o700)
        parent = root / "archive"
        parent.mkdir(mode=parent_mode)
        archive = parent / "mail.sqlite"
        env = os.environ.copy()
        env.update(PATH=str(binaries) + os.pathsep + env["PATH"],
                   STAT_STYLE=style, VANDELAY_BIN=str(binaries / "vandelay"))
        env.pop("VANDELAY_PASSWORD", None)
        env.pop("VANDELAY_PASSWORD_FILE", None)
        if password_file:
            password = root / "password"
            password.write_text("synthetic-password")
            password.chmod(0o600)
            env["VANDELAY_PASSWORD_FILE"] = str(password)
        else:
            env["VANDELAY_PASSWORD"] = "synthetic-password"
        result = subprocess.run(
            ["bash", str(SCRIPT), "--url", "https://mail.example.test",
             "--user", "test@example.test", "--archive", str(archive)],
            env=env, capture_output=True, text=True,
        )
        return result, archive

    def test_private_archive_with_both_stat_flavors(self):
        for style in ("gnu", "bsd"):
            for password_file in (False, True):
                with self.subTest(style=style, password_file=password_file):
                    with tempfile.TemporaryDirectory() as directory:
                        result, archive = self.run_archive(
                            Path(directory), style, password_file=password_file
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
                        self.assertEqual(archive.read_bytes(), b"synthetic archive")
                        self.assertNotIn("synthetic-password", result.stdout + result.stderr)

    def test_public_directory_is_rejected(self):
        for style in ("gnu", "bsd"):
            with self.subTest(style=style), tempfile.TemporaryDirectory() as directory:
                result, archive = self.run_archive(Path(directory), style, parent_mode=0o755)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(archive.exists())


if __name__ == "__main__":
    unittest.main()
