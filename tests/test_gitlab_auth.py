#!/usr/bin/env python3
import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "gitlab-auth.py"
SPEC = importlib.util.spec_from_file_location("gitlab_auth", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class GitLabAuthTests(unittest.TestCase):
    def test_auth_classification(self):
        self.assertEqual(MODULE.classify("POST", "/users/sign_in", "302"), "login_success")
        self.assertEqual(MODULE.classify("POST", "/users/sign_in", "200"), "login_failed")
        self.assertIsNone(MODULE.classify("GET", "/users/sign_in", "200"))

    def test_corrupt_state_fails_closed(self):
        original = MODULE.STATE
        try:
            with tempfile.TemporaryDirectory() as directory:
                MODULE.STATE = str(pathlib.Path(directory) / "state.json")
                pathlib.Path(MODULE.STATE).write_text("{", encoding="utf-8")
                with self.assertRaises(SystemExit):
                    MODULE.load_state()
        finally:
            MODULE.STATE = original


if __name__ == "__main__":
    unittest.main()
