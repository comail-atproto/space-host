"""Tests for scripts/tested_tree.py PR check reuse verification."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tested_tree


REPO = "comail-atproto/space-host"
MAIN_SHA = "a" * 40
PR_HEAD_SHA = "b" * 40
TREE_SHA = "c" * 40


class TestedTreeTests(unittest.TestCase):
    def _mock_responses(self, *, tree_sha=TREE_SHA, pr_tree_sha=TREE_SHA, run_conclusion="success",
                        jobs=None, merge_commit_sha=MAIN_SHA, head_repo=REPO, run_path=".github/workflows/ci.yml"):
        if jobs is None:
            jobs = [
                {"name": "go", "conclusion": "success"},
                {"name": "race", "conclusion": "success"},
                {"name": "dependency-security", "conclusion": "success"},
            ]

        def fake_api(endpoint):
            if endpoint == f"repos/{REPO}/commits/{MAIN_SHA}":
                return {"sha": MAIN_SHA, "commit": {"tree": {"sha": tree_sha}}}
            if endpoint == f"repos/{REPO}/commits/{MAIN_SHA}/pulls":
                return [{
                    "number": 10,
                    "state": "closed",
                    "merged_at": "2026-12-31T20:00:00Z",
                    "merge_commit_sha": merge_commit_sha,
                    "base": {"repo": {"full_name": REPO}},
                    "head": {"sha": PR_HEAD_SHA, "repo": {"full_name": head_repo}},
                }]
            if endpoint == f"repos/{REPO}/commits/{PR_HEAD_SHA}":
                return {"sha": PR_HEAD_SHA, "commit": {"tree": {"sha": pr_tree_sha}}}
            if endpoint == f"repos/{REPO}/actions/runs?head_sha={PR_HEAD_SHA}&event=pull_request&per_page=100":
                return {"workflow_runs": [{
                    "id": 999,
                    "path": run_path,
                    "status": "completed",
                    "conclusion": run_conclusion,
                    "repository": {"full_name": REPO},
                    "head_repository": {"full_name": head_repo},
                }]}
            if endpoint == f"repos/{REPO}/actions/runs/999/jobs?per_page=100":
                return {"jobs": jobs}
            raise AssertionError(f"unexpected endpoint: {endpoint}")

        return fake_api

    def test_reuses_when_tree_and_all_required_jobs_passed(self):
        with patch.object(tested_tree, "gh_api", side_effect=self._mock_responses()):
            self.assertTrue(tested_tree.can_reuse(REPO, MAIN_SHA, ".github/workflows/ci.yml", ["go", "race", "dependency-security"]))

    def test_rejects_when_tree_sha_differs(self):
        with patch.object(tested_tree, "gh_api", side_effect=self._mock_responses(pr_tree_sha="d" * 40)):
            self.assertFalse(tested_tree.can_reuse(REPO, MAIN_SHA, ".github/workflows/ci.yml", ["go", "race", "dependency-security"]))

    def test_rejects_when_required_job_was_skipped_for_stack_or_docs(self):
        jobs = [
            {"name": "go", "conclusion": "skipped"},
            {"name": "race", "conclusion": "success"},
            {"name": "dependency-security", "conclusion": "success"},
        ]
        with patch.object(tested_tree, "gh_api", side_effect=self._mock_responses(jobs=jobs)):
            self.assertFalse(tested_tree.can_reuse(REPO, MAIN_SHA, ".github/workflows/ci.yml", ["go", "race", "dependency-security"]))

    def test_rejects_fork_pr_and_mismatched_merge_commit(self):
        with patch.object(tested_tree, "gh_api", side_effect=self._mock_responses(head_repo="someone/space-host")):
            self.assertFalse(tested_tree.can_reuse(REPO, MAIN_SHA, ".github/workflows/ci.yml", ["go", "race", "dependency-security"]))
        with patch.object(tested_tree, "gh_api", side_effect=self._mock_responses(merge_commit_sha="e" * 40)):
            self.assertFalse(tested_tree.can_reuse(REPO, MAIN_SHA, ".github/workflows/ci.yml", ["go", "race", "dependency-security"]))


if __name__ == "__main__":
    unittest.main()
