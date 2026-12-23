import json
import subprocess
import sys

import pytest

import policy


@pytest.fixture
def repositories(tmp_path, monkeypatch):
    authority = tmp_path / "authority"
    candidate = tmp_path / "candidate"

    def git(repo, *args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True)

    def commit(repo, content):
        path = repo / policy.LEGACY_EXCEPTION_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(content, encoding="utf-8")
        git(repo, "add", "-A")
        git(
            repo,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "fixture",
        )
        return git(repo, "rev-parse", "HEAD").strip()

    git(tmp_path, "init", "-q", "-b", "trunk", str(authority))
    git(tmp_path, "init", "-q", "-b", "proposal", str(candidate))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "iac-test/example")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(candidate))
    monkeypatch.setenv("AUTHORITY_TOKEN", "fixture-token")
    monkeypatch.setattr(policy, "REPOSITORY", candidate)
    fetch_default_branch = policy.fetch_default_branch

    def fetch_from_fixture(run_git, remote):
        assert remote == "https://github.com/iac-test/example.git"
        return fetch_default_branch(run_git, authority.as_uri())

    monkeypatch.setattr(policy, "fetch_default_branch", fetch_from_fixture)
    return authority, candidate, commit


EMPTY = '{"exceptions": []}'


@pytest.mark.parametrize("modes", [[], ["--security-fixes", "explicit"]])
def test_report_identifies_default_branch_separately_from_candidate(
    repositories, monkeypatch, tmp_path, modes
):
    authority, candidate, commit = repositories
    authority_sha = commit(authority, EMPTY)
    candidate_sha = commit(candidate, EMPTY + "\n")
    output = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "policy.py",
            "--repo",
            str(candidate),
            "--base",
            candidate_sha,
            "--output",
            str(output),
            "--exception-authority",
            "default-branch",
            *modes,
        ],
    )
    assert policy.main() == 0
    assert json.loads(output.read_text())["exception_authority"] == {
        "source": "default-branch",
        "commit": authority_sha,
    }


@pytest.mark.parametrize(("mode", "exit_code"), [("explicit", 1), ("automatic", 0)])
def test_unverifiable_oci_publication_age_exit_code(
    repositories, monkeypatch, capsys, mode, exit_code
):
    authority, candidate, commit = repositories
    commit(authority, EMPTY)
    head = commit(candidate, EMPTY)
    image = policy.Dependency(
        "oci", "iac-test/example", "sha256:" + "a" * 64, "Dockerfile"
    )
    monkeypatch.setattr(policy, "dependency_changes", lambda *_: ([image], {}))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "policy.py",
            "--repo",
            str(candidate),
            "--base",
            head,
            "--exception-authority",
            "default-branch",
            "--security-fixes",
            mode,
        ],
    )
    assert policy.main() == exit_code
    captured = capsys.readouterr()
    assert json.loads(captured.out)["results"][0]["status"] == "unverifiable"
    if exit_code:
        assert captured.err.startswith("unverifiable: oci:iac-test/example@")
    else:
        assert captured.err == ""


@pytest.mark.parametrize("side", ["candidate", "default-branch authority"])
@pytest.mark.parametrize("invalid", [None, '{"exceptions": {}}'])
def test_each_tree_must_independently_contain_valid_exceptions(
    repositories, monkeypatch, capsys, side, invalid
):
    authority, candidate, commit = repositories
    commit(authority, invalid if side == "default-branch authority" else EMPTY)
    candidate_sha = commit(candidate, invalid if side == "candidate" else EMPTY)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "policy.py",
            "--repo",
            str(candidate),
            "--base",
            candidate_sha,
            "--exception-authority",
            "default-branch",
        ],
    )
    assert policy.main() == 2
    assert f"{side} exceptions" in capsys.readouterr().err


def test_only_authority_entries_reach_cooldown_checker(repositories, monkeypatch):
    authority, candidate, commit = repositories
    record = {
        "ecosystem": "pypi",
        "artifact": "iac-test",
        "version": "1.2.3",
        "reason": "Test fixture",
        "reference": "https://example.invalid/review",
        "approver": "Test Reviewer",
        "created_at": "2026-09-08T00:00:00Z",
        "expires_at": "2026-09-10T00:00:00Z",
    }
    commit(authority, json.dumps({"exceptions": [record]}))
    head = commit(
        candidate, json.dumps({"exceptions": [{**record, "reason": "Proposed edit"}]})
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "policy.py",
            "--repo",
            str(candidate),
            "--base",
            head,
            "--now",
            "2026-09-09T00:00:00Z",
            "--exception-authority",
            "default-branch",
            "--security-fixes",
            "explicit",
        ],
    )

    def check(dependencies, exceptions, now, cache, urgent, previous, advisories):
        assert exceptions == {("pypi", "iac-test", "1.2.3"): record}
        assert urgent == {}
        assert advisories is None
        return []

    monkeypatch.setattr(policy, "check", check)
    monkeypatch.setattr(
        policy, "fixes_are_trusted", lambda _: pytest.fail("checked automatic fixes")
    )
    monkeypatch.setattr(
        policy, "AdvisoryLookup", lambda: pytest.fail("initialized advisory lookup")
    )
    assert policy.main() == 0


def test_default_branch_verification_rejects_inconsistent_fetch():
    def git(command, *_):
        return {
            "ls-remote": f"ref: refs/heads/trunk\tHEAD\n{'a' * 40}\tHEAD\n",
            "fetch": "",
            "rev-parse": f"{'b' * 40}\n",
        }[command]

    with pytest.raises(ValueError, match="changed during fetch"):
        policy.fetch_default_branch(git, "https://example.invalid/example.git")
