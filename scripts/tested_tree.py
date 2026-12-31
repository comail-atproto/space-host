#!/usr/bin/env python3
"""Check whether a main commit matches a tested PR tree in this repository."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess


def gh_api(endpoint):
    out = subprocess.check_output(["gh", "api", endpoint], text=True)
    return json.loads(out)


def _tree_sha(repo, sha):
    data = gh_api(f"repos/{repo}/commits/{sha}")
    return data.get("commit", {}).get("tree", {}).get("sha")


def can_reuse(repo, sha, workflow_path, required_checks):
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        return False
    target_tree = _tree_sha(repo, sha)
    if not target_tree:
        return False
    pulls = gh_api(f"repos/{repo}/commits/{sha}/pulls")
    if not isinstance(pulls, list):
        return False
    for pr in pulls:
        if not pr.get("merged_at") or pr.get("merge_commit_sha") != sha:
            continue
        if pr.get("base", {}).get("repo", {}).get("full_name") != repo:
            continue
        head = pr.get("head") or {}
        if head.get("repo", {}).get("full_name") != repo:
            continue
        pr_sha = head.get("sha", "")
        if not re.fullmatch(r"[0-9a-f]{40}", pr_sha) or _tree_sha(repo, pr_sha) != target_tree:
            continue
        runs = gh_api(f"repos/{repo}/actions/runs?head_sha={pr_sha}&event=pull_request&per_page=100")
        matching = [
            run for run in runs.get("workflow_runs", [])
            if run.get("path") == workflow_path
            and run.get("repository", {}).get("full_name") == repo
            and run.get("head_repository", {}).get("full_name") == repo
            and run.get("status") == "completed"
        ]
        if not matching or matching[0].get("conclusion") != "success":
            continue
        jobs_resp = gh_api(f"repos/{repo}/actions/runs/{matching[0]['id']}/jobs?per_page=100")
        outcomes = {job.get("name"): job.get("conclusion") for job in jobs_resp.get("jobs", [])}
        if all(outcomes.get(name) == "success" for name in required_checks):
            return True
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--checks", nargs="+", required=True)
    args = parser.parse_args()
    try:
        reuse = can_reuse(args.repo, args.sha, args.workflow, args.checks)
    except (subprocess.CalledProcessError, json.JSONDecodeError, KeyError, ValueError):
        reuse = False
    value = "true" if reuse else "false"
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as fh:
            fh.write(f"reuse={value}\n")
    print(f"reuse={value}")


if __name__ == "__main__":
    main()
