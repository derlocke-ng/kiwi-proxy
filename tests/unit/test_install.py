"""install.sh: an update that is stopped anywhere leaves a program that runs.

The real installer, into a prefix of its own, with a `cp` that fails at each copy in
turn, and once with a new version that does not start."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
APP, MODULE = "kiwi-proxy", "kiwi_proxy"
PROXY = next(  # beside this checkout, or in it (CI)
    (p for p in (ROOT.parent / "kiwi-proxy", ROOT / "kiwi-proxy") if (p / "install.sh").is_file()),
    ROOT.parent / "kiwi-proxy",
)
pytestmark = pytest.mark.skipif(
    not (PROXY / "install.sh").is_file(), reason="needs the kiwi-proxy checkout beside this one"
)


@pytest.fixture
def box(tmp_path):
    """A prefix with kiwi-proxy and this app installed, and the sources to update from."""
    stub = tmp_path / "stub"
    stub.mkdir()
    for tool in ("systemctl", "podman", "gtk-update-icon-cache", "update-desktop-database"):
        (stub / tool).write_text("#!/bin/sh\nexit 0\n")
        (stub / tool).chmod(0o755)
    # The launchers run python3: the one of this test run, which has pydantic.
    (stub / "python3").write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')
    (stub / "python3").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "HOME": str(home),
        "PATH": f"{stub}:{os.environ['PATH']}",
        "KIWI_PREFIX": str(home / ".local"),
        "KIWI_SCOPE": "user",
    }
    src = {}
    for root in {PROXY, ROOT}:
        src[root.name] = tmp_path / "src" / root.name
        shutil.copytree(
            root, src[root.name],
            ignore=shutil.ignore_patterns(".git", ".venv", ".claude", "__pycache__", "plan"),
        )  # fmt: skip

    class Box:
        prefix = home / ".local"
        lib = prefix / "lib" / APP
        source = src[ROOT.name]

        def run(self, action="update", name=ROOT.name, **extra):
            return subprocess.run(
                ["bash", str(src[name] / "install.sh")],
                env=env | {"KIWI_ACTION": action} | extra, capture_output=True, text=True,
            )  # fmt: skip

        def version(self):
            out = subprocess.run(
                [str(self.prefix / "bin" / APP), "--version"],
                env=env,
                capture_output=True,
                text=True,
            )
            return out.stdout.strip() if out.returncode == 0 else f"BROKEN: {out.stderr[-200:]}"

        def failing_cp(self, at):
            count = tmp_path / "count"
            count.write_text("0")
            (stub / "cp").write_text(
                f"#!/bin/sh\nn=$(($(cat {count})+1)); echo $n > {count}\n"
                f'[ $n = {at} ] && {{ echo "cp: no space left on device" >&2; exit 1; }}\n'
                f'exec {shutil.which("cp")} "$@"\n'
            )
            (stub / "cp").chmod(0o755)

        def leftovers(self):
            return sorted(p.name for p in self.lib.parent.iterdir() if "." in p.name)

    b = Box()
    for name in dict.fromkeys((PROXY.name, ROOT.name)):
        done = b.run("install", name)
        assert done.returncode == 0, done.stderr
    return b


@pytest.mark.parametrize("at", [1, 2, 3])
def test_an_update_stopped_at_any_copy_leaves_the_program_running(box, at):
    before = box.version()
    assert before.startswith(APP)
    box.failing_cp(at)
    done = box.run()
    if at <= 3:
        assert done.returncode != 0
    assert box.version() == before and box.leftovers() == []
    box.failing_cp(0)
    assert box.run().returncode == 0 and box.version() == before and box.leftovers() == []


def test_a_new_version_that_does_not_start_is_not_installed(box):
    before = box.version()
    (box.source / "src" / MODULE / "cli.py").write_text("raise SystemExit('broken build')\n")
    done = box.run()
    assert done.returncode != 0 and "the installed one stays" in done.stderr
    assert box.version() == before


def test_files_that_went_away_are_gone_after_an_update(box):
    old = box.lib / MODULE / "from_an_older_version.py"
    old.write_text("")
    assert box.run().returncode == 0 and not old.exists()


def test_an_update_cut_off_between_the_two_moves_is_picked_up(box):
    """Where mv cannot exchange two folders, there are two moves."""
    before = box.version()
    box.lib.rename(box.lib.with_name(f"{APP}.old"))
    assert box.run().returncode == 0
    assert box.version() == before and box.leftovers() == []


def test_without_exchange_the_update_works_too(box, tmp_path):
    (tmp_path / "stub" / "mv").write_text(
        '#!/bin/sh\ncase "$*" in *--exchange*) exit 1 ;; esac\n'
        + f'exec {shutil.which("mv")} "$@"\n'
    )
    (tmp_path / "stub" / "mv").chmod(0o755)
    assert box.run().returncode == 0 and box.version().startswith(APP) and box.leftovers() == []


def test_two_builds_of_one_image_wait_for_each_other(monkeypatch, tmp_path):
    """Right after an update, two apps starting at once both found the image old and
    both built it; the second now waits and finds it current."""
    import threading
    import time

    from kiwi_proxy import setup

    state, builds = {"current": False}, []

    def image_state(*_a):
        return "current" if state["current"] else "stale"

    def build(*_a, **_k):
        builds.append(1)  # counted at the start: two at once are two
        time.sleep(0.2)
        state["current"] = True

    monkeypatch.setattr(setup, "image_state", image_state)
    monkeypatch.setattr(
        setup.subprocess,
        "run",
        lambda *a, **k: (build(), __import__("subprocess").CompletedProcess(a, 0, "", ""))[1],
    )
    runs = [threading.Thread(target=setup.build_images) for _ in range(3)]
    monkeypatch.setattr(setup, "IMAGES", setup.IMAGES[:1])
    for t in runs:
        t.start()
    for t in runs:
        t.join()
    assert len(builds) == 1
