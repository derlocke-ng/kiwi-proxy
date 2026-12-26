"""Snapshots: the folder, the encryption, and which copy is newer.

Real gpg and zstd (the format is the product: a snapshot must open by hand), with
the passphrase stretching turned down so the tests stay fast. Two devices are two
sets of XDG directories pointing at one folder.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import importlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from kiwi_proxy import snapshots
from kiwi_proxy.snapshots import crypt
from kiwi_proxy.snapshots.folder import Folder

pytestmark = pytest.mark.skipif(
    bool(crypt.missing_tools()), reason="snapshots need gpg and zstd on the test machine"
)

PASS = "correct horse battery staple"
REAL_GPG_HOME = crypt._gpg_home  # before any fixture swaps it
FOLDER_MODULE = importlib.import_module("kiwi_proxy.snapshots.folder")


@pytest.fixture(scope="session")
def _gpg_home():
    """One gpg home for the whole run: a fresh one per call (what the app does)
    costs a gpg-agent start each time, which is most of a test's time."""
    home = tempfile.mkdtemp(prefix="kp-test-gpg-")
    yield home
    subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)


@pytest.fixture(autouse=True)
def _fast_gpg(monkeypatch, _gpg_home):
    monkeypatch.setattr(crypt, "S2K_COUNT", 1024)
    monkeypatch.setattr(crypt, "_gpg_home", lambda: contextlib.nullcontext(_gpg_home))
    snapshots._session.clear()
    Folder.forget_unlocked()
    yield
    snapshots._session.clear()
    Folder.forget_unlocked()


def test_each_call_gets_its_own_gpg_home_and_leaves_nothing(monkeypatch, tmp_path):
    """What the app really does (the fixture above swaps it for speed)."""
    monkeypatch.setattr(crypt, "_gpg_home", REAL_GPG_HOME)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    crypt.encrypt_bytes(b"x", tmp_path / "x.gpg", PASS)
    assert crypt.decrypt_bytes(tmp_path / "x.gpg", PASS) == b"x"
    assert list((tmp_path / "run" / "kiwi-proxy").iterdir()) == []
    leftover = subprocess.run(["pgrep", "-f", str(tmp_path)], capture_output=True, text=True)
    assert leftover.stdout.strip() == "", "a gpg-agent outlived its call"


def device(tmp_path: Path, monkeypatch, name: str) -> None:
    """Act as another machine: its own data, config, cache and runtime dirs, and
    nothing remembered in this process."""
    for var in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
        monkeypatch.setenv(var, str(tmp_path / name / var.lower()))
    snapshots._session.clear()
    Folder.forget_unlocked()


def text_fill(text: str):
    def fill(tar):
        snapshots.add_bytes(tar, "data.txt", text.encode())

    return fill


def read_snapshot(meta, tmp_path: Path) -> str:
    out = tmp_path / f"out-{meta.id}"
    snapshots.folder().extract(meta, out)
    return (out / "data.txt").read_text()


# ------------------------------------------------------------- the folder
def test_setup_makes_a_folder_and_another_device_joins_it(tmp_path, monkeypatch):
    shared = tmp_path / "Nextcloud" / "kiwi-snapshots"
    device(tmp_path, monkeypatch, "lime")
    s, created = snapshots.setup(shared, PASS, device_name="lime")
    assert created and s.device_name == "lime" and s.keep == 5
    assert (shared / "folder.json").is_file() and (shared / "check.gpg").is_file()

    device(tmp_path, monkeypatch, "titan")
    with pytest.raises(snapshots.BadPassphrase):
        snapshots.setup(shared, "a wrong passphrase", device_name="titan")
    s2, created2 = snapshots.setup(shared, PASS, device_name="titan")
    assert not created2 and s2.device_id != s.device_id
    assert snapshots.unlocked()


def test_a_new_folder_wants_a_long_passphrase_and_an_empty_place(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    with pytest.raises(snapshots.SnapshotError, match="at least 12"):
        snapshots.setup(tmp_path / "f", "short")
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "photo.jpg").write_text("x")
    with pytest.raises(snapshots.SnapshotError, match="not empty"):
        snapshots.setup(busy, PASS)


def test_a_leaked_folder_says_nothing(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    snapshots.take("exit", "item-1", "mullvad-secret-name", text_fill("password=hunter2"))
    names = [str(p.relative_to(shared)) for p in shared.rglob("*")]
    assert not any("mullvad" in n or "exit" in n or "lime" in n for n in names)
    for path in shared.rglob("*.gpg"):
        blob = path.read_bytes()
        assert b"hunter2" not in blob and b"mullvad" not in blob and b"lime" not in blob


def test_a_snapshot_opens_by_hand_with_gpg_and_zstd(tmp_path, monkeypatch):
    """The promise in the docs: no kiwi app needed to get your data back."""
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS)
    meta = snapshots.take("exit", "item-1", "work", text_fill("hello"))
    snap = snapshots.folder().snap_file(meta)
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    out = tmp_path / "by-hand"
    out.mkdir()
    gpg = subprocess.run(
        [
            "gpg", "--homedir", str(home), "--batch", "--quiet", "--pinentry-mode", "loopback",
            "--passphrase", PASS, "-d", str(snap),
        ],
        capture_output=True, check=True,
    )  # fmt: skip
    plain = subprocess.run(["zstd", "-d", "-c"], input=gpg.stdout, capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(out)], input=plain.stdout, check=True)
    assert (out / "data.txt").read_text() == "hello"


def test_a_damaged_or_half_synced_snapshot_is_refused(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS)
    meta = snapshots.take("exit", "item-1", "work", text_fill("hello" * 100))
    f = snapshots.folder()
    snap = f.snap_file(meta)
    data = bytearray(snap.read_bytes())
    data[len(data) // 2] ^= 0xFF
    snap.write_bytes(bytes(data))
    with pytest.raises(snapshots.SnapshotError, match="damaged"):
        f.extract(meta, tmp_path / "x")
    snap.write_bytes(bytes(data[: len(data) // 2]))
    with pytest.raises(snapshots.NotReady):
        f.extract(meta, tmp_path / "y")


def test_sync_client_leftovers_are_ignored(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS)
    meta = snapshots.take("exit", "item-1", "work", text_fill("a"))
    f = snapshots.folder()
    d = f.item_dir("exit", "item-1")
    shutil.copy(f.meta_file(meta), d / f"{meta.id} (conflicted copy 2026-11-10).meta.gpg")
    (d / f"{'0' * 16}.meta.gpg.part").write_bytes(b"half")
    assert [m.id for m in f.metas()] == [meta.id]


def test_keep_prunes_the_oldest(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS)
    s = snapshots.load_settings()
    s.keep = 3
    snapshots.save_settings(s)
    taken = [snapshots.take("exit", "item-1", "work", text_fill(str(i))).id for i in range(5)]
    left = snapshots.history("exit", "item-1")
    assert [m.id for m in left] == list(reversed(taken[-3:]))
    assert len(list(snapshots.folder().item_dir("exit", "item-1").glob("*.snap.gpg"))) == 3


def test_metas_are_cached_and_read_back_on_a_new_device(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    for i in range(4):
        snapshots.take("exit", f"item-{i}", f"exit{i}", text_fill("x"))
    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    cat = snapshots.catalog(("exit",))
    assert sorted(m[0].name for m in cat.values()) == ["exit0", "exit1", "exit2", "exit3"]
    assert {m[0].device for m in cat.values()} == {"lime"}
    cache = Path(os.environ["XDG_CACHE_HOME"]) / "kiwi-proxy" / "snapshot-meta-2"
    assert len(list(cache.rglob("*.json"))) == 4


# --------------------------------------------------------------- lineage
def test_which_copy_is_newer_follows_lineage_not_clocks(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    assert snapshots.relation("exit", "e", here=True).state == "only_here"
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    assert snapshots.relation("exit", "e", here=True).state == "same"
    snapshots.mark_changed("exit", "e")
    assert snapshots.relation("exit", "e", here=True).state == "changed_here"

    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    rel = snapshots.relation("exit", "e", here=False)
    assert rel.state == "not_here" and rel.head.id == a.id
    snapshots.restore("exit", "e", a.id, lambda staging, meta: None, here=False)
    assert snapshots.relation("exit", "e", here=True).state == "same"
    b = snapshots.take("exit", "e", "work", text_fill("B"))
    assert b.parent == a.id

    device(tmp_path, monkeypatch, "lime")
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "diverged"  # lime changed A too, and titan made B from A
    assert rel.head.id == b.id and rel.head.device == "titan"
    # "keep this device's": its snapshot wins over B, everywhere
    c = snapshots.take("exit", "e", "work", text_fill("C"), supersede=rel.heads)
    assert snapshots.relation("exit", "e", here=True).state == "same"
    assert b.id in c.ancestors

    device(tmp_path, monkeypatch, "titan")
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "folder_newer" and rel.head.id == c.id


def test_a_restore_keeps_what_was_here_aside(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    snapshots.mark_changed("exit", "e")
    kept = []

    def keep_current():
        kept.append(snapshots.take("exit", "e", "work", text_fill("local"), aside=True))

    seen = []
    snapshots.restore(
        "exit", "e", a.id, lambda staging, meta: seen.append((staging / "data.txt").read_text()),
        here=True, keep_current=keep_current,
    )  # fmt: skip
    assert seen == ["A"] and kept and kept[0].aside
    assert snapshots.relation("exit", "e", here=True).state == "same"  # aside is not a head
    assert read_snapshot(kept[0], tmp_path) == "local"


def _keep(n: int) -> None:
    s = snapshots.load_settings()
    s.keep = n
    snapshots.save_settings(s)


def _restore_over_local(sid: str) -> tuple[list[str], list]:
    """Restore `sid` over a changed copy that holds "local"; what was put in
    place, and the copies kept aside."""
    kept, seen = [], []
    snapshots.mark_changed("exit", "e")
    snapshots.restore(
        "exit", "e", sid, lambda staging, meta: seen.append((staging / "data.txt").read_text()),
        here=True,
        keep_current=lambda: kept.append(
            snapshots.take("exit", "e", "work", text_fill("local"), aside=True)
        ),
    )  # fmt: skip
    return seen, kept


def test_the_undo_copy_survives_a_restore_that_keeps_one_snapshot(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    _keep(1)
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    seen, kept = _restore_over_local(a.id)
    assert seen == ["A"]
    assert kept[0].id in [m.id for m in snapshots.history("exit", "e")]
    assert read_snapshot(kept[0], tmp_path) == "local"
    # and the next snapshots do not push it out either: it is the only copy
    snapshots.take("exit", "e", "work", text_fill("B"))
    assert read_snapshot(kept[0], tmp_path) == "local"
    assert len(snapshots.history("exit", "e")) == 2


def test_restoring_the_oldest_snapshot_does_not_delete_it_first(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    _keep(5)
    taken = [snapshots.take("exit", "e", "work", text_fill(x)) for x in "ABCDE"]
    seen, kept = _restore_over_local(taken[0].id)
    assert seen == ["A"]
    assert read_snapshot(kept[0], tmp_path) == "local"
    assert taken[0].id in [m.id for m in snapshots.history("exit", "e")]


def test_a_failed_restore_changes_nothing_and_keeps_every_snapshot(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    _keep(1)
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    snapshots.mark_changed("exit", "e")

    def broken(staging, meta):
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        snapshots.restore("exit", "e", a.id, broken, here=True, keep_current=lambda: None)
    assert [m.id for m in snapshots.history("exit", "e")] == [a.id]
    assert snapshots.relation("exit", "e", here=True).state == "changed_here"


def _other_device(parent, device_name, data, *, aside=False):
    """A snapshot another device wrote from `parent`."""
    return snapshots.folder().write(
        kind="exit", item="e", name="work", device=device_name, device_id=device_name,
        parent=parent.id, ancestors=[parent.id, *parent.ancestors], app="t", version="1",
        fill=text_fill(data), aside=aside,
    )  # fmt: skip


def test_a_change_while_the_folder_is_away_is_remembered(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    (tmp_path / "shared").rename(tmp_path / "away")
    Folder.forget_unlocked()
    snapshots.mark_changed("exit", "e")
    snapshots.mark_changed("exit", "never-snapshotted")  # nothing to note it in: fine
    (tmp_path / "away").rename(tmp_path / "shared")
    assert snapshots.relation("exit", "e", here=True).state == "changed_here"
    kept = []
    snapshots.restore(
        "exit", "e", a.id, lambda s, m: None, here=True,
        keep_current=lambda: kept.append(snapshots.take("exit", "e", "work", text_fill("x"), aside=True)),
    )  # fmt: skip
    assert kept


def test_two_newer_copies_are_a_choice_not_the_newest(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    b = _other_device(a, "titan", "B")
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "folder_newer" and not rel.several and rel.pick().id == b.id
    c = _other_device(a, "desk", "C")
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "diverged" and rel.several and {m.id for m in rel.choices} == {b.id, c.id}
    assert "titan" in rel.describe() and "desk" in rel.describe()
    with pytest.raises(snapshots.SnapshotError, match="copies that differ.*titan"):
        rel.pick()
    # one chosen: the other is the only question left, and keeping mine settles it
    snapshots.restore("exit", "e", b.id, lambda s, m: None, here=True)
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "diverged" and not rel.several and rel.head.id == c.id
    snapshots.take("exit", "e", "work", text_fill("mine"), supersede=rel.heads)
    assert snapshots.relation("exit", "e", here=True).state == "same"


def test_a_choice_between_two_copies_is_asked_for_once(tmp_path, monkeypatch):
    shared, item = tmp_path / "shared", ("profile", "p1")

    def pc(name: str) -> None:
        device(tmp_path, monkeypatch, name)
        snapshots.setup(shared, PASS, device_name=name)

    def take(text: str):
        snapshots.mark_changed(*item)
        return snapshots.take(*item, "work", text_fill(text))

    def state() -> str:
        return snapshots.relation(*item, here=True).state

    def bring(sid: str, here: bool = True) -> None:
        snapshots.restore(*item, sid, lambda _s, _m: None, here=here, keep_current=lambda: None)

    pc("lime")
    first = take("a")
    pc("titan")
    bring(first.id, here=False)
    theirs = take("titan's")
    pc("lime")
    ours = take("lime's")
    assert state() == "diverged"
    bring(theirs.id)
    assert state() == "same", "lime chose titan's"
    pc("titan")
    assert state() == "diverged", "titan cannot know it yet"
    pc("lime")
    take("goes on")
    assert state() == "same"
    pc("titan")
    assert state() == "folder_newer"
    assert ours.id in {m.id for m in snapshots.history(*item)}, "the other copy can still be had"
    # a line that comes later is a new question
    late = take("titan was offline")
    pc("lime")
    assert state() == "diverged"
    bring(late.id)
    assert state() == "same"
    take("lime goes on")
    # going back to an older one of a line is no such choice
    bring(theirs.id)
    assert state() == "folder_newer"


def test_both_changed_names_the_other_device(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    b = _other_device(a, "titan", "B")
    snapshots.take("exit", "e", "work", text_fill("newer, here"))
    rel = snapshots.relation("exit", "e", here=True)
    assert rel.state == "diverged" and not rel.several and rel.head.id == b.id


def test_another_devices_clock_does_not_push_out_the_undo_copy(tmp_path, monkeypatch):
    import datetime as dt

    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    _keep(1)
    a = snapshots.take("exit", "e", "work", text_fill("A"))
    real = FOLDER_MODULE._now
    monkeypatch.setattr(FOLDER_MODULE, "_now", lambda: dt.datetime(2030, 1, 1, tzinfo=dt.UTC))
    theirs = _other_device(a, "titan", "theirs", aside=True)
    monkeypatch.setattr(FOLDER_MODULE, "_now", real)
    _seen, kept = _restore_over_local(a.id)
    left = {m.id for m in snapshots.history("exit", "e")}
    assert {a.id, kept[0].id, theirs.id} <= left
    snapshots.take("exit", "e", "work", text_fill("B"))
    assert kept[0].id in {m.id for m in snapshots.history("exit", "e")}


@pytest.mark.parametrize("item", ["..", ".", "../x", "/etc", "a/b", "", ".hidden", "a\nb"])
def test_an_item_is_a_name_never_a_path(tmp_path, monkeypatch, item):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    f = snapshots.folder()
    m = f.write(
        kind="module", item=item, name="x", device="titan", device_id="t", parent=None,
        ancestors=[], app="t", version="1", fill=text_fill("evil"),
    )  # fmt: skip
    assert f.metas() == [] and f.metas("module", item) == [], "not even listed"
    for call in (
        lambda: snapshots.take("module", item, "x", text_fill("x")),
        lambda: snapshots.restore("module", item, m.id, lambda s, _m: None, here=False),
    ):
        with pytest.raises(snapshots.SnapshotError, match="not the name"):
            call()


def test_both_names_of_a_file_are_in_the_archive(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS, device_name="lime")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a-left-out").write_text("same")
    os.link(src / "a-left-out", src / "one")
    os.link(src / "one", src / "two")

    def keep(info):
        ok = (info.isfile() or info.isdir()) and "left-out" not in info.name
        return info if ok else None

    meta = snapshots.take("box", "b", "b", lambda tar: tar.add(src, arcname="home", filter=keep))
    out = {}
    snapshots.restore(
        "box", "b", meta.id,
        lambda s, m: out.update({p.name: p.read_text() for p in (s / "home").iterdir()}), here=False,
    )  # fmt: skip
    assert out == {"one": "same", "two": "same"}


# ---------------------------------------------------------- the passphrase
def test_lock_forgets_and_auto_says_so(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    assert snapshots.auto("exit", "e", "work", text_fill("x")) is None  # not set up: silent
    snapshots.setup(tmp_path / "shared", PASS)
    assert snapshots.auto("exit", "e", "work", text_fill("x")) is None  # taken
    snapshots.lock()
    assert not snapshots.unlocked()
    note = snapshots.auto("exit", "e", "work", text_fill("y"))
    assert note and "locked" in note
    with pytest.raises(snapshots.Locked):
        snapshots.folder()
    snapshots.unlock(PASS)
    assert len(snapshots.history("exit", "e")) == 1


def test_a_passphrase_kept_here_that_no_longer_fits_reads_as_locked(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS)
    folder_id = Folder.at(shared).id
    snapshots.keyring.store(folder_id, "an old passphrase", label="x")
    snapshots._session.clear()
    Folder.forget_unlocked()
    with pytest.raises(snapshots.Locked, match="no longer opens"):
        snapshots.folder()


def test_in_use_markers_name_the_other_device(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    snapshots.mark_in_use("profile", "p1")
    assert snapshots.in_use_elsewhere("profile", "p1") == []
    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    assert [d for d, _since in snapshots.in_use_elsewhere("profile", "p1")] == ["lime"]
    device(tmp_path, monkeypatch, "lime")
    snapshots.clear_in_use("profile", "p1")
    device(tmp_path, monkeypatch, "titan")
    assert snapshots.in_use_elsewhere("profile", "p1") == []


def test_a_mark_a_crash_left_is_cleared_from_another_device(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    now = FOLDER_MODULE._now
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    monkeypatch.setattr(FOLDER_MODULE, "_now", lambda: now() - dt.timedelta(days=60, hours=1))
    snapshots.mark_in_use("profile", "p1")  # and crashed
    snapshots.mark_in_use("profile", "p2")
    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    monkeypatch.setattr(FOLDER_MODULE, "_now", now)
    snapshots.mark_in_use("profile", "p1")
    seen = snapshots.in_use_elsewhere("profile", "p1")
    assert snapshots.in_use_text(seen).startswith("lime for 60 days (since ")
    snapshots.not_in_use("profile", "p1", seen)
    assert snapshots.in_use_elsewhere("profile", "p1") == []
    assert snapshots.in_use_elsewhere("profile", "p2"), "another item's mark stays"
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(shared, PASS, device_name="lime")
    assert [d for d, _ in snapshots.in_use_elsewhere("profile", "p1")] == ["titan"], "ours stays"
    snapshots.mark_in_use("profile", "p1")  # lime is back and uses it again
    device(tmp_path, monkeypatch, "titan")
    snapshots.setup(shared, PASS, device_name="titan")
    snapshots.not_in_use("profile", "p1", seen)  # a question that was still open
    assert len(snapshots.in_use_elsewhere("profile", "p1")) == 1, "a newer mark is not the old one"


def test_a_short_id_must_mean_one_snapshot(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS)
    one = snapshots.take("exit", "e", "x", text_fill("x"))
    many = [dataclasses.replace(one, id=f"ab{i}" + "0" * 13) for i in range(3)]
    assert snapshots.find(many, "ab1").id == many[1].id == snapshots.find(many, many[1].id).id
    with pytest.raises(snapshots.SnapshotError, match="3 snapshots begin"):
        snapshots.find(many, "ab")
    for none in ("", "cd"):
        with pytest.raises(snapshots.SnapshotError, match="no snapshot"):
            snapshots.find(many, none)


def test_a_folder_id_is_never_a_path(tmp_path, monkeypatch):
    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS)
    marker = tmp_path / "shared" / "folder.json"
    marker.write_text(json.dumps(json.loads(marker.read_text()) | {"id": "../../.."}))
    with pytest.raises(snapshots.SnapshotError, match="not a kiwi snapshot folder"):
        Folder.at(tmp_path / "shared")


def test_an_age_reads_like_a_person():
    now = dt.datetime(2026, 12, 26, 12, 0, tzinfo=dt.UTC)
    ages = {
        dt.timedelta(seconds=-90): "1 minute",  # the other device's clock is ahead
        dt.timedelta(minutes=5): "5 minutes",
        dt.timedelta(minutes=61): "1 hour",
        dt.timedelta(hours=47): "47 hours",
        dt.timedelta(days=60, hours=3): "60 days",
    }
    assert {k: snapshots.age_text(now - k, now) for k in ages} == ages


def test_when_text_reads_like_a_person():
    import datetime as dt

    now = dt.datetime(2026, 11, 10, 15, 0).astimezone()
    assert snapshots.when_text(now.replace(hour=14, minute=5), now) == "today 14:05"
    assert snapshots.when_text(now - dt.timedelta(days=1), now).startswith("yesterday")
    assert snapshots.when_text(now - dt.timedelta(days=3), now).startswith("7 November")
    assert snapshots.size_text(9 * 1024 * 1024) == "9 MB"
    assert snapshots.size_text(4500) == "4 kB"


def test_pruning_never_drops_the_newest_of_a_line(tmp_path, monkeypatch):
    """Even when another device's clock runs ahead: the copy this device stands on
    stays."""
    import datetime as dt

    device(tmp_path, monkeypatch, "lime")
    snapshots.setup(tmp_path / "shared", PASS)
    s = snapshots.load_settings()
    s.keep = 2
    snapshots.save_settings(s)
    future = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
    real_now = FOLDER_MODULE._now
    monkeypatch.setattr(FOLDER_MODULE, "_now", lambda: future)  # a clock gone wrong
    snapshots.take("exit", "e", "work", text_fill("1"), aside=True)
    snapshots.take("exit", "e", "work", text_fill("2"), aside=True)
    monkeypatch.setattr(FOLDER_MODULE, "_now", real_now)
    newest = snapshots.take("exit", "e", "work", text_fill("3"))
    left = [m.id for m in snapshots.history("exit", "e")]
    assert newest.id in left and len(left) == 2


def test_two_readers_of_the_folder_do_not_trip_over_each_others_cache(tmp_path, monkeypatch):
    """Kiwi Fox's window reads it on two threads; one listing failed (seen in CI)."""
    import threading
    from types import SimpleNamespace

    folder = importlib.import_module("kiwi_proxy.snapshots.folder")  # the package has folder() too

    monkeypatch.setattr(folder.Folder, "_cache_dir", lambda self: tmp_path / "cache")
    f = folder.Folder.__new__(folder.Folder)
    meta = SimpleNamespace(id="e1f075fe961c5562", to_json=lambda: b"{}" * 2000)
    errors = []

    def put():
        try:
            for _ in range(200):
                f._cache_put(meta)
        except OSError as exc:
            errors.append(exc)

    threads = [threading.Thread(target=put) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert [p.name for p in (tmp_path / "cache").iterdir()] == [f"{meta.id}.json"]
