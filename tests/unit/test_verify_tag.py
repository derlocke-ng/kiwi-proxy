"""images.yml publishes only what .github/verify-tag.sh accepts: tried
offline against a throwaway repository and key, with no publication."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / ".github" / "verify-tag.sh"
pytestmark = pytest.mark.skipif(
    not (shutil.which("git") and shutil.which("ssh-keygen")), reason="needs git and ssh-keygen"
)


def _git(repo, *args, check=True):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=check)


@pytest.fixture
def repo(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q")
    for k, v in {
        "user.email": "t@example.invalid", "user.name": "t", "gpg.format": "ssh",
        "user.signingkey": str(key), "commit.gpgsign": "false", "tag.gpgsign": "false",
    }.items():  # fmt: skip
        _git(r, "config", k, v)
    (r / ".github").mkdir()
    (r / ".github" / "allowed_signers").write_text(
        f"t@example.invalid {(key.with_suffix('.pub')).read_text()}"
    )
    (r / "kiwi.manifest").write_text("NAME=x\nVERSION=1.2.0\n")
    _git(r, "add", ".")
    _git(r, "commit", "-q", "-m", "one")
    return r


def _verify(repo, tag):
    return subprocess.run(["bash", str(SCRIPT), tag], cwd=repo, capture_output=True, text=True)


def test_a_signed_tag_of_the_checkout_passes(repo):
    _git(repo, "tag", "-s", "v1.2.0", "-m", "v1.2.0")
    got = _verify(repo, "v1.2.0")
    assert got.returncode == 0, got.stderr


@pytest.mark.parametrize(
    ("make", "says"),
    [
        (lambda r: _git(r, "tag", "v1.2.0"), "lightweight"),
        (lambda r: _git(r, "tag", "-a", "v1.2.0", "-m", "v1.2.0"), "not signed"),
        (
            lambda r: _git(
                r, "-c", f"user.signingkey={r.parent / 'other'}", "tag", "-s", "v1.2.0", "-m", "x"
            ),
            "not signed",
        ),
    ],
)
def test_an_unsigned_or_foreign_tag_is_refused(repo, make, says):
    make(repo)
    got = _verify(repo, "v1.2.0")
    assert got.returncode == 1 and says in got.stderr


def test_a_version_the_manifest_does_not_say_is_refused(repo):
    _git(repo, "tag", "-s", "v1.3.0", "-m", "v1.3.0")
    got = _verify(repo, "v1.3.0")
    assert got.returncode == 1 and "VERSION=1.2.0" in got.stderr


def test_a_checkout_that_is_not_the_tag_is_refused(repo):
    _git(repo, "tag", "-s", "v1.2.0", "-m", "v1.2.0")
    (repo / "x").write_text("later")
    _git(repo, "add", "x")
    _git(repo, "commit", "-q", "-m", "two")
    got = _verify(repo, "v1.2.0")
    assert got.returncode == 1 and "not v1.2.0's commit" in got.stderr


@pytest.mark.parametrize("tag", ["latest", "v1.2.0;id", "1.2.0", "v1.2.0-rc1"])
def test_names_that_are_not_release_tags_are_refused(repo, tag):
    got = _verify(repo, tag)
    assert got.returncode == 1 and "not a release tag" in got.stderr
