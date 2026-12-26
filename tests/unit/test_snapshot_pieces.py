"""Snapshots in pieces: a big item's snapshot writes only what changed, and comes back
the same on another device; late, damaged and deleted files harm nothing."""

from __future__ import annotations

import datetime as dt
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from test_snapshots import FOLDER_MODULE, PASS, _fast_gpg, _gpg_home, device  # noqa: F401

from kiwi_proxy import snapshots
from kiwi_proxy.snapshots import crypt, pieces
from kiwi_proxy.snapshots.folder import Folder

pytestmark = pytest.mark.skipif(
    bool(crypt.missing_tools()), reason="snapshots need gpg and zstd on the test machine"
)
MB = 1 << 20
ITEM = ("profile", "p1")


def noise(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


def a_profile(root: Path) -> Path:
    """A tree like a browser's: a database, many small files, the odd things."""
    home = root / "home"
    (home / "storage").mkdir(parents=True)
    (home / "places.sqlite").write_bytes(noise(5 * MB, 1))
    for i in range(40):
        (home / "storage" / f"{i}.bin").write_bytes(noise(20_000, 100 + i))
    (home / "same-as-0").write_bytes((home / "storage" / "0.bin").read_bytes())
    (home / "empty").touch()
    (home / "run.sh").write_text("#!/bin/sh\n")
    (home / "run.sh").chmod(0o755)
    (home / "link").symlink_to("/usr/bin/env")
    (home / os.fsdecode(b"caf\xe9")).write_text("a name that is not UTF-8")
    os.utime(home / "run.sh", (1_700_000_000.25, 1_700_000_000.25))
    return home


def fill_from(home: Path):
    return lambda tar: tar.add(home, arcname="home")


def tree(home: Path) -> dict:
    out = {}
    for p in sorted(home.rglob("*")):
        st = p.lstat()
        what = os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None
        out[os.fsencode(p.relative_to(home))] = (
            what,
            None if p.is_symlink() else (st.st_mode & 0o777, round(st.st_mtime, 3)),
        )
    return out


def take(home: Path, **more):
    snapshots.mark_changed(*ITEM)
    return snapshots.take(*ITEM, "work", fill_from(home), **more)


def bring(sid: str, to: Path, *, here: bool = False) -> Path:
    def apply(staging: Path, _meta) -> None:
        (staging / "home").rename(to)

    snapshots.restore(*ITEM, sid, apply, here=here)
    return to


def pack_of(meta) -> Path:
    return snapshots.folder().item_dir(*ITEM) / f"{meta.id}.pack.gpg"


def change(home: Path, seed: int, where: int = 2 * MB) -> None:
    with (home / "places.sqlite").open("r+b") as fh:  # some pages of a database, in place
        fh.seek(where)
        fh.write(noise(30_000, seed))


def files(kind: str) -> set[Path]:
    return set(snapshots.folder().item_dir(*ITEM).glob(f"*.{kind}.gpg"))


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """Act as one of two devices over one folder."""

    def become(name: str) -> None:
        device(tmp_path, monkeypatch, name)
        snapshots.setup(tmp_path / "shared", PASS, device_name=name)

    become("lime")
    snapshots.set_pieces(True)
    return become


def test_a_second_snapshot_writes_only_what_changed_and_comes_back_the_same(pc, tmp_path):
    home = a_profile(tmp_path)
    first = take(home)
    assert first.size > 5 * MB and first.pieces["needs"] == {} and first.total > first.size
    change(home, 7)
    (home / "storage" / "3.bin").unlink()
    (home / "new").write_text("new")
    before = tree(home)
    second = take(home)
    assert second.size < 200_000, "two pieces of the database, a small file"
    assert set(second.pieces["needs"]) == {first.id} and second.total > 5 * MB
    pc("titan")
    assert snapshots.relation(*ITEM, here=False).state == "not_here"
    assert tree(bring(second.id, tmp_path / "there")) == before
    assert not (tmp_path / "there" / "storage" / "3.bin").exists()
    # titan writes all of it once, and only what changed from then on
    change(tmp_path / "there", 8, MB)
    whole = take(tmp_path / "there")
    assert whole.size > 5 * MB and whole.pieces["needs"] == {}
    change(tmp_path / "there", 9, MB)
    third = take(tmp_path / "there")
    assert third.size < 200_000 and set(third.pieces["needs"]) == {whole.id}
    assert snapshots.relation(*ITEM, here=True).state == "same"
    pc("lime")
    assert snapshots.relation(*ITEM, here=True).state == "folder_newer"
    assert tree(bring(third.id, tmp_path / "back", here=True)) == tree(tmp_path / "there")
    # back on lime: its own pieces still count, however many snapshots titan took
    change(tmp_path / "back", 10, 3 * MB)
    fourth = take(tmp_path / "back")
    assert fourth.size < 300_000 and set(fourth.pieces["needs"]) <= {first.id, second.id}


def test_nothing_new_writes_no_pack(pc, tmp_path):
    home = a_profile(tmp_path)
    take(home)
    again = take(home)
    assert again.size == 0 and len(files("pack")) == 1 and len(files("list")) == 2
    assert tree(bring(again.id, tmp_path / "there", here=True)) == tree(home)


def test_a_small_one_stays_whole(pc, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "a").write_bytes(noise(200_000, 1))
    assert take(home).pieces is None and not files("list")
    (home / "b").write_bytes(noise(5 * MB, 2))
    assert take(home).pieces is not None


def test_nothing_changes_until_it_is_turned_on_and_it_can_be_turned_off(tmp_path, monkeypatch):
    def become(name: str) -> None:
        device(tmp_path, monkeypatch, name)
        snapshots.setup(tmp_path / "shared", PASS, device_name=name)

    become("lime")
    snapshots.save_settings(snapshots.load_settings().model_copy(update={"keep": 1}))
    marker = tmp_path / "shared" / "folder.json"
    new = json.loads(marker.read_text())
    home = a_profile(tmp_path)
    whole = take(home)
    assert whole.pieces is None and whole.size > 5 * MB and not snapshots.status().in_pieces
    assert json.loads(marker.read_text()) == new and new["format"] == 1, "an older app reads it"
    snapshots.set_pieces(True)
    assert json.loads(marker.read_text()) == new | {"format": 2, "pieces": True}
    become("titan")  # one switch for every device
    assert snapshots.status().in_pieces
    assert tree(bring(whole.id, tmp_path / "there")) == tree(home), "one made before"
    become("lime")
    change(home, 7)
    first = take(home)
    assert first.pieces is not None and first.pieces["needs"] == {}
    snapshots.set_pieces(False)
    assert json.loads(marker.read_text())["format"] == 2, "one in pieces is still there"
    assert not snapshots.status().in_pieces
    change(home, 8)
    last = take(home)
    assert last.pieces is None and last.size > 5 * MB
    assert json.loads(marker.read_text()) == new, "an older app reads the folder again"
    assert tree(bring(last.id, tmp_path / "back", here=True)) == tree(home)


def test_turned_off_an_undo_copy_does_not_hold_the_folder_back(pc, tmp_path):
    keep(1)
    home = a_profile(tmp_path)
    take(home)
    undo = take(home, aside=True)
    snapshots.set_pieces(False)
    says = lambda: json.loads((tmp_path / "shared" / "folder.json").read_text())["format"]  # noqa: E731
    kept = lambda: undo.id in {m.id for m in snapshots.history(*ITEM)}  # noqa: E731
    for seed in range(2):
        change(home, seed)
        take(home)
    assert kept() and says() == 2, "still the way back"
    change(home, 9)
    last = take(home)
    assert not kept() and says() == 1 and not files("pack") and not files("list")
    assert tree(bring(last.id, tmp_path / "there", here=True)) == tree(home)


def test_an_app_that_cannot_read_pieces_says_to_update(pc, tmp_path, monkeypatch):
    take(a_profile(tmp_path))
    assert Folder.at(tmp_path / "shared").format == 2
    monkeypatch.setattr(FOLDER_MODULE, "FORMAT", 1)  # an older Kiwi Proxy
    with pytest.raises(snapshots.SnapshotError, match="newer version"):
        snapshots.folder()
    # what an app does as it starts a profile must not fail on it, and is not forgotten
    snapshots.mark_changed(*ITEM)
    monkeypatch.setattr(FOLDER_MODULE, "FORMAT", 2)
    assert snapshots.relation(*ITEM, here=True).state == "changed_here"


@pytest.mark.parametrize("late", ["list", "first pack", "own pack"])
def test_one_that_has_not_arrived_cannot_be_restored(pc, tmp_path, late):
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    second = take(home)
    f = snapshots.folder()
    d = f.item_dir(*ITEM)
    path = {
        "list": d / f"{second.id}.list.gpg",
        "first pack": d / f"{first.id}.pack.gpg",
        "own pack": d / f"{second.id}.pack.gpg",
    }[late]
    away = tmp_path / "away"
    path.rename(away)
    pc("titan")
    assert not snapshots.folder().ready(second)
    with pytest.raises(snapshots.NotReady):
        bring(second.id, tmp_path / "there")
    away.rename(path)
    assert tree(bring(second.id, tmp_path / "there")) == tree(home)


def test_a_damaged_pack_is_refused_and_the_next_snapshot_does_not_lean_on_it(pc, tmp_path):
    home = a_profile(tmp_path)
    first = take(home)
    pack = pack_of(first)
    data = bytearray(pack.read_bytes())
    data[len(data) // 2] ^= 1  # the size stays
    pack.write_bytes(data)
    with pytest.raises(snapshots.SnapshotError, match="damaged"):
        bring(first.id, tmp_path / "there", here=True)
    change(home, 7)
    second = take(home)
    assert second.pieces["needs"] == {} and second.size > 5 * MB
    pc("titan")
    assert tree(bring(second.id, tmp_path / "there")) == tree(home)


def keep(number: int) -> None:
    snapshots.save_settings(snapshots.load_settings().model_copy(update={"keep": number}))


def test_packs_stay_while_needed_and_go_after(pc, tmp_path):
    keep(1)
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    second = take(home)
    assert len(files("meta")) == len(files("list")) == 1, "the first snapshot is gone"
    assert files("pack") == {pack_of(first), pack_of(second)}, "its pack is not: it is needed"
    strange = snapshots.folder().item_dir(*ITEM) / f"{'ab' * 8}.meta.gpg"
    strange.write_bytes(b"cannot be read here")
    (home / "places.sqlite").write_bytes(noise(5 * MB, 99))  # nothing of it is left
    third = take(home)
    unneeded = {first.id, second.id} - set(third.pieces["needs"])
    assert unneeded and pack_of(first).exists(), "what cannot be read may need it"
    strange.unlink()
    snapshots.folder().prune(*ITEM, 1)
    left = {f.name[:16] for f in files("pack")}
    assert left == {third.id, *third.pieces["needs"]} and not left & unneeded
    assert tree(bring(third.id, tmp_path / "again", here=True)) == tree(home)


def test_a_pack_that_is_gone_is_written_again(pc, tmp_path):
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    second = take(home)
    assert snapshots.relation(*ITEM, here=True).state == "same"
    pack_of(first).unlink()  # somebody deleted it by hand
    assert not snapshots.folder().ready(second)
    assert snapshots.relation(*ITEM, here=True).state == "changed_here", "so the app takes one"
    third = snapshots.take(*ITEM, "work", fill_from(home))
    assert snapshots.folder().ready(third) and first.id not in third.pieces["needs"]
    pc("titan")
    assert tree(bring(third.id, tmp_path / "there")) == tree(home)


def test_a_device_away_for_long_loses_nothing_to_the_others(tmp_path, monkeypatch):
    """Two folders that are synced now and then, as with a real sync client: what one
    device deleted goes on the other as well, whatever that one did meanwhile."""
    known: dict[str, set[str]] = {}

    def become(name: str) -> None:
        device(tmp_path, monkeypatch, name)
        snapshots.setup(tmp_path / f"folder-{name}", PASS, device_name=name)

    def listed(root: Path) -> set[str]:
        return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}

    def sync(*names: str) -> None:
        roots = [tmp_path / f"folder-{n}" for n in names]
        before = known.get("all", set())
        now = [listed(r) if r.exists() else before for r in roots]
        gone = {f for f in before if any(f not in n for n in now)}
        everything = set().union(*now) - gone
        for root, had in zip(roots, now, strict=True):
            for f in had & gone:
                (root / f).unlink(missing_ok=True)
            for f in everything - had:
                source = next(r for r, n in zip(roots, now, strict=True) if f in n)
                (root / f).parent.mkdir(parents=True, exist_ok=True)
                (root / f).write_bytes((source / f).read_bytes())
        known["all"] = everything

    become("lime")
    snapshots.set_pieces(True)
    keep(1)
    home = a_profile(tmp_path)
    first = take(home)
    sync("lime", "titan")
    become("titan")
    keep(1)
    there = bring(first.id, tmp_path / "there")
    # titan is away. lime goes on until nothing of the old database is left
    become("lime")
    for seed in range(5):
        (home / "places.sqlite").write_bytes(noise(5 * MB, 50 + seed))
        take(home)
    # titan, away, goes on from the copy it has
    become("titan")
    change(there, 33)
    assert snapshots.folder().ready(take(there))
    change(there, 35)
    away = take(there)
    assert away.size < 200_000
    was = tree(there)
    sync("lime", "titan")
    for name in ("lime", "titan"):
        become(name)
        assert snapshots.folder().ready(away), f"on {name}"
        assert tree(bring(away.id, tmp_path / f"got-{name}", here=True)) == was
    become("lime")  # and lime, going on, still leaves titan's alone
    keep(1)
    for seed in range(3):
        change(home, 70 + seed)
        take(home)
    sync("lime", "titan")
    become("titan")
    change(there, 34)
    snapshots.mark_changed(*ITEM)
    assert snapshots.folder().ready(snapshots.take(*ITEM, "work", fill_from(there)))


def test_a_pack_that_goes_while_a_snapshot_is_written(pc, tmp_path):
    """A sync client can delete a file at any moment; what is reported as taken is whole."""
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    calls = []

    def fill(tar: tarfile.TarFile) -> None:
        calls.append(1)
        tar.add(home, arcname="home")
        pack_of(first).unlink(missing_ok=True)  # after it was found good

    second = snapshots.take(*ITEM, "work", fill)
    assert len(calls) == 2 and snapshots.folder().ready(second)
    assert first.id not in second.pieces["needs"]
    assert tree(bring(second.id, tmp_path / "there", here=True)) == tree(home)


def test_the_undo_copy_is_the_last_one_taken_whatever_the_clock_said(pc, tmp_path, monkeypatch):
    home = a_profile(tmp_path)
    now = FOLDER_MODULE._now
    monkeypatch.setattr(FOLDER_MODULE, "_now", lambda: now() + dt.timedelta(days=400))
    early = take(home, aside=True)  # the clock was wrong
    monkeypatch.setattr(FOLDER_MODULE, "_now", now)
    change(home, 7)
    undo = take(home, aside=True)
    take(home)
    snapshots.folder().prune(*ITEM, 1)
    left = {m.id for m in snapshots.history(*ITEM)}
    assert undo.id in left and early.id not in left


def test_a_version_before_pieces_takes_no_pack_for_a_snapshot(pc, tmp_path):
    """It may meet the files before the folder's new format, or have the folder open: it
    deletes `<id>.snap.gpg` with a snapshot. No pack is called that."""
    take(a_profile(tmp_path))
    assert not files("snap") and files("pack") and files("list")


def my_id() -> str:
    return snapshots.load_settings().device_id


def test_each_device_cleans_up_only_what_it_wrote(pc, tmp_path):
    keep(1)
    home = a_profile(tmp_path)
    theirs = [take(home)]
    change(home, 1)
    theirs.append(take(home))
    pc("titan")
    keep(1)
    there = bring(theirs[-1].id, tmp_path / "there")
    for seed in range(4):
        change(there, 10 + seed)
        take(there)
    left = {m.id for m in snapshots.history(*ITEM) if m.device == "lime"}
    assert left == {theirs[-1].id}, "lime's last one is lime's to delete"
    assert snapshots.folder().ready(theirs[-1])


def test_a_device_that_is_gone_can_be_removed_and_loses_nothing_if_it_was_not(pc, tmp_path):
    home = a_profile(tmp_path)
    old = take(home)
    lime = my_id()
    with pytest.raises(snapshots.SnapshotError, match="this device"):
        snapshots.forget_device(lime)
    snapshots.mark_in_use(*ITEM)
    pc("titan")
    listed = {d.name: d for d in snapshots.devices()}
    assert set(listed) == {"lime"} and listed["lime"].size > 5 * MB
    # the only copy there is: it stays
    assert [m.id for m in snapshots.forget_device(lime)] == [old.id]
    assert snapshots.folder().ready(old) and snapshots.in_use_elsewhere(*ITEM) == []
    there = bring(old.id, tmp_path / "there")
    assert [m.id for m in snapshots.forget_device(lime)] == [old.id], "nor before titan has one"
    change(there, 5)
    ours = take(there)
    assert snapshots.forget_device(lime) == []
    assert [d.name for d in snapshots.devices()] == ["titan"]
    assert {f.name[:16] for f in files("pack") | files("list") | files("meta")} == {ours.id}
    assert tree(bring(ours.id, tmp_path / "again", here=True)) == tree(there)
    # it was not gone after all
    pc("lime")
    assert snapshots.relation(*ITEM, here=True).state == "folder_newer"
    change(home, 6)
    back = take(home)
    assert back.size > 5 * MB and back.pieces["needs"] == {} and snapshots.folder().ready(back)


def test_what_stays_of_a_removed_device_stays_whole(pc, tmp_path):
    """The snapshot that stays is what an undo copy of the same device was built on."""
    home = a_profile(tmp_path)
    only = take(home)
    change(home, 4)
    undo = take(home, aside=True)
    assert set(undo.pieces["needs"]) == {only.id}
    lime = my_id()
    pc("titan")
    assert [m.id for m in snapshots.forget_device(lime)] == [only.id]
    assert snapshots.folder().ready(only)
    bring(only.id, tmp_path / "there")


@pytest.mark.parametrize("why", ["incomplete", "unreadable"])
def test_nothing_is_removed_on_a_guess(pc, tmp_path, why):
    home = a_profile(tmp_path)
    old = take(home)
    lime = my_id()
    pc("titan")
    there = bring(old.id, tmp_path / "there")
    change(there, 5)
    newer = take(there)
    if why == "incomplete":
        pack_of(newer).rename(tmp_path / "late")
    else:
        (pack_of(newer).parent / f"{'ab' * 8}.meta.gpg").write_bytes(b"?")
    assert [m.id for m in snapshots.forget_device(lime)] == [old.id]
    assert snapshots.folder().ready(old)


def test_a_reinstalled_device_is_a_new_one_whatever_its_name(tmp_path, monkeypatch):
    def become(disk: str) -> None:  # another disk, the same name
        device(tmp_path, monkeypatch, disk)
        snapshots.setup(tmp_path / "shared", PASS, device_name="lime")

    become("before")
    snapshots.set_pieces(True)
    home = a_profile(tmp_path)
    old = take(home)
    become("after")
    there = bring(old.id, tmp_path / "there")
    change(there, 5)
    new = take(there)
    assert new.pieces["needs"] == {}
    both = snapshots.devices()
    assert [d.name for d in both] == ["lime", "lime"] and both[0].id == my_id() != both[1].id
    assert snapshots.forget_device(both[1].id) == [] and snapshots.folder().ready(new)


@pytest.mark.parametrize("how", ["a cloned disk", "an old backup"])
def test_two_devices_with_one_identity_part(tmp_path, monkeypatch, how):
    def become(disk: str) -> None:
        device(tmp_path, monkeypatch, disk)
        snapshots.setup(tmp_path / "shared", PASS)

    become("one")
    snapshots.set_pieces(True)
    keep(1)
    home = a_profile(tmp_path)
    take(home)
    shutil.copytree(tmp_path / "one", tmp_path / "two")
    twin = tmp_path / "twin"
    shutil.copytree(home, twin, symlinks=True)
    change(home, 1)
    last = take(home)
    one = my_id()
    if how == "an old backup":  # the same device, set back to an earlier day
        shutil.rmtree(tmp_path / "one")
    become("two")
    assert my_id() == one
    (twin / "places.sqlite").write_bytes(noise(5 * MB, 77))
    theirs = take(twin)
    assert my_id() != one and theirs.device_id == my_id() and theirs.pieces["needs"] == {}
    theirs = take(twin)
    assert snapshots.folder().ready(last), "what the other one wrote is not touched"
    if how == "a cloned disk":
        become("one")
        change(home, 2)
        again = take(home)
        assert my_id() == one and again.size < 200_000
        assert snapshots.folder().ready(theirs)


def test_a_folder_that_comes_back_bit_by_bit_loses_nothing(pc, tmp_path):
    """The sync folder was made again: the packs arrive before the snapshots that need them."""
    keep(1)
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 1)
    second = take(home)
    assert set(second.pieces["needs"]) == {first.id}, "the first snapshot itself is pruned"
    d, away = snapshots.folder().item_dir(*ITEM), tmp_path / "away"
    away.mkdir()
    for f in [*d.glob("*.meta.gpg"), *d.glob("*.list.gpg")]:
        f.rename(away / f.name)
    (home / "places.sqlite").write_bytes(noise(5 * MB, 40))
    third = take(home)  # writes, and cleans up
    assert third.id != second.id
    for f in away.iterdir():
        f.rename(d / f.name)
    assert snapshots.folder().ready(second), "all it needs is still there"
    # it is this device's to delete as before, once it is seen again
    take(home)
    take(home)
    assert not pack_of(second).exists() or second.id in take(home).pieces["needs"]


def test_what_was_forgotten_elsewhere_is_not_waited_for(pc, tmp_path):
    home = a_profile(tmp_path)
    take(home)
    pc("titan")
    snapshots.forget(*ITEM)
    pc("lime")
    new = take(home)
    assert new.pieces["needs"] == {}
    own = FOLDER_MODULE._Own.load(snapshots.folder(), *ITEM)
    assert set(own.snaps) == {new.id} == set(own.files)


@pytest.mark.parametrize("what", ["the snapshot", "damaged"])
def test_what_happens_right_after_it_was_written_counts_too(pc, tmp_path, monkeypatch, what):
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    real, done = Folder._write, []

    def then(self, *args):
        meta = real(self, *args)
        if not done:
            done.append(meta)
            if what == "damaged":  # as long as before
                pack_of(first).write_bytes(bytes(pack_of(first).stat().st_size))
            else:
                self.meta_file(meta).unlink()
        return meta

    monkeypatch.setattr(Folder, "_write", then)
    second = take(home)
    assert second.id != done[0].id and not pack_of(done[0]).exists()
    assert tree(bring(second.id, tmp_path / "there", here=True)) == tree(home)


def test_one_that_stays_is_past_however_many_come_after_it(tmp_path, monkeypatch):
    def become(name: str) -> None:
        device(tmp_path, monkeypatch, name)
        snapshots.setup(tmp_path / "shared", PASS, device_name=name)

    become("lime")
    snapshots.set_pieces(True)
    home = tmp_path / "home"
    home.mkdir()
    (home / "a").write_bytes(noise(5 * MB, 1))
    first = take(home)
    become("titan")
    keep(1)
    bring(first.id, tmp_path / "there")
    small = tmp_path / "small"
    small.mkdir()
    for i in range(60):  # small ones, for speed
        (small / "a").write_text(str(i))
        take(small)
    rel = snapshots.relation(*ITEM, here=True)
    assert rel.state == "same" and len(rel.heads) == 1
    become("lime")
    assert snapshots.relation(*ITEM, here=False).head.device == "titan"


def test_turned_on_while_another_app_is_at_work(pc, tmp_path):
    snapshots.set_pieces(False)
    home = a_profile(tmp_path)

    def fill(tar: tarfile.TarFile) -> None:
        tar.add(home, arcname="home")
        snapshots.set_pieces(True)  # in Kiwi Proxy, while Kiwi Fox takes this one

    snapshots.take(*ITEM, "work", fill)
    assert snapshots.status().in_pieces
    assert json.loads((tmp_path / "shared" / "folder.json").read_text())["format"] == 2


def test_a_folder_of_a_newer_version_is_said_not_failed_on(pc, tmp_path):
    marker = tmp_path / "shared" / "folder.json"
    marker.write_text(json.dumps(json.loads(marker.read_text()) | {"format": 9}))
    st = snapshots.status()
    assert "update the app" in st.problem and not st.unlocked and not st.in_pieces
    assert not snapshots.unlocked()
    snapshots.lock()
    snapshots.forget_local(*ITEM)


def test_the_folders_format_follows_what_is_in_it(pc, tmp_path):
    """Turned off on one device while another, away, still wrote in pieces."""
    marker = tmp_path / "shared" / "folder.json"
    says = lambda: json.loads(marker.read_text())  # noqa: E731
    home = a_profile(tmp_path)
    keep(1)
    snapshots.set_pieces(False)
    take(home)
    assert says()["format"] == 1
    pc("titan")
    away = snapshots.folder()
    away.in_pieces = True  # what it still believed
    meta = away.write(
        kind=ITEM[0],
        item=ITEM[1],
        name="work",
        device="titan",
        device_id=snapshots.load_settings().device_id,
        parent=None,
        ancestors=[],
        app="x",
        version="1",
        fill=fill_from(home),
    )
    assert says()["format"] == 2 and not snapshots.status().in_pieces
    # the sync client let the other device's folder.json win
    marker.write_text(json.dumps(says() | {"format": 1}))
    pc("lime")
    assert snapshots.history(*ITEM)
    assert says()["format"] == 2, "said again as soon as somebody looks"
    change(home, 3)
    take(home)
    assert says()["format"] == 2 and snapshots.folder().ready(meta)


def test_what_an_older_version_kept_of_a_snapshot_is_not_used(pc, tmp_path):
    meta = take(a_profile(tmp_path))
    f = snapshots.folder()
    d = json.loads(meta.to_json())
    del d["pieces"], d["format"], d["seq"]
    old = FOLDER_MODULE.paths.cache_dir() / "snapshot-meta" / f.id / f"{meta.id}.json"
    old.parent.mkdir(parents=True)
    old.write_text(json.dumps(d))
    for kept in f._cache_dir().glob("*.json"):
        kept.unlink()
    assert snapshots.history(*ITEM)[0].pieces is not None and f.ready(snapshots.history(*ITEM)[0])
    Folder.forget_unlocked()
    snapshots.folder()
    assert not old.exists(), "nor left lying around"


def test_a_lost_file_is_noticed_by_the_window_too(pc, tmp_path):
    meta = take(a_profile(tmp_path))
    pack_of(meta).unlink()
    f = snapshots.folder()
    rel = snapshots.relation(*ITEM, here=True, metas=f.metas(*ITEM), folder_id=f.id)
    assert rel.state == snapshots.relation(*ITEM, here=True).state == "changed_here"


def test_a_list_of_another_snapshot_is_refused(pc, tmp_path, monkeypatch):
    home = a_profile(tmp_path)
    take(home)
    one = take(home)
    (home / "empty").rename(home / "still-empty")
    two = take(home)
    d = snapshots.folder().item_dir(*ITEM)
    real = pieces.read_listing

    def swapped(path, passphrase, *sid):  # replaced after it was checked
        return real(d / f"{two.id}.list.gpg", passphrase, *sid)

    monkeypatch.setattr(pieces, "read_listing", swapped)
    with pytest.raises(snapshots.SnapshotError):
        bring(one.id, tmp_path / "there", here=True)
    assert not (tmp_path / "there").exists()


def test_a_list_that_does_not_add_up_is_refused(pc, tmp_path, monkeypatch):
    meta = take(a_profile(tmp_path))
    real = pieces.read_listing

    def shorter(*args):
        listing = real(*args)
        next(f for f in listing.files if f["name"].endswith("places.sqlite"))["size"] -= 3
        return listing

    monkeypatch.setattr(pieces, "read_listing", shorter)
    with pytest.raises(snapshots.SnapshotError, match="not all of it"):
        bring(meta.id, tmp_path / "there", here=True)


def test_a_file_said_to_be_empty_but_with_pieces_is_refused(pc, tmp_path, monkeypatch):
    meta = take(a_profile(tmp_path))
    real = pieces.read_listing

    def emptied(*args):
        listing = real(*args)
        next(f for f in listing.files if f["name"].endswith("places.sqlite"))["size"] = 0
        return listing

    monkeypatch.setattr(pieces, "read_listing", emptied)
    with pytest.raises(snapshots.SnapshotError, match="not all of it"):
        bring(meta.id, tmp_path / "there", here=True)


def test_a_write_that_is_cut_off_at_the_end_leaves_nothing(pc, tmp_path, monkeypatch):
    home = a_profile(tmp_path)
    real = FOLDER_MODULE._replace_from_part
    for ending in (".pack.gpg", ".list.gpg", ".meta.gpg"):

        def replace(part, final, ending=ending):
            if final.name.endswith(ending):
                raise OSError("no space left on device")
            real(part, final)

        monkeypatch.setattr(FOLDER_MODULE, "_replace_from_part", replace)
        with pytest.raises(OSError, match="no space"):
            take(home)
        assert list(snapshots.folder().item_dir(*ITEM).iterdir()) == []
    monkeypatch.setattr(FOLDER_MODULE, "_replace_from_part", real)
    # the power went between two of the files: what is there without a snapshot goes later
    meta = take(home)
    snapshots.folder().meta_file(meta).unlink()
    own = FOLDER_MODULE._Own.load(snapshots.folder(), *ITEM)
    del own.snaps[meta.id]
    own.save()
    take(home)
    assert not pack_of(meta).exists()
    # or right after the last one
    meta = take(home)
    own = FOLDER_MODULE._Own.load(snapshots.folder(), *ITEM)
    del own.snaps[meta.id]
    own.save()
    snapshots.folder().prune(*ITEM, 5)
    assert take(home).size == 0, "it is built on all the same"
    assert len(files("list")) == len(files("meta"))


def test_a_folder_that_is_still_arriving_is_not_taken_for_a_strange_one(pc, tmp_path):
    take(a_profile(tmp_path))
    marker = tmp_path / "shared" / "folder.json"
    marker.rename(tmp_path / "away")
    with pytest.raises(snapshots.NotReady, match="not fully arrived"):
        snapshots.setup(tmp_path / "shared", PASS, device_name="titan")
    assert not marker.exists(), "and no new folder is made of it"


def test_both_devices_change_it_and_either_copy_can_be_had(pc, tmp_path):
    home = a_profile(tmp_path)
    first = take(home)
    pc("titan")
    there = bring(first.id, tmp_path / "there")
    change(there, 21)
    theirs = take(there)
    pc("lime")
    change(home, 22, 3 * MB)
    ours = take(home)
    rel = snapshots.relation(*ITEM, here=True)
    assert rel.state == "diverged" and {h.id for h in rel.heads} == {ours.id, theirs.id}
    kept = []
    snapshots.restore(
        *ITEM,
        theirs.id,
        lambda staging, _m: (staging / "home").rename(tmp_path / "got"),
        here=True,
        keep_current=lambda: kept.append(take(home, aside=True)) or kept[0],
    )
    assert tree(tmp_path / "got") == tree(there)
    assert tree(bring(kept[0].id, tmp_path / "undone", here=True)) == tree(home)


def test_many_small_packs_and_mostly_unused_ones_are_written_together(monkeypatch):
    where = {"big": ("a", 0, 1000)}
    packs = {"a": 1000}
    for i in range(30):
        where[f"p{i}"] = (f"s{i}", 0, 5)
        packs[f"s{i}"] = 5
    assert pieces.worth_keeping(pieces.Listing([], where, packs), 0) == {"a"}
    few = pieces.Listing([], {"x": ("a", 0, 400), "y": ("b", 0, 600)}, {"a": 1000, "b": 1000})
    assert pieces.worth_keeping(few, 0) == {"b"}
    assert pieces.worth_keeping(few, pieces.FULL_AFTER) == set()


def test_after_many_in_a_row_a_full_one_is_written(pc, tmp_path, monkeypatch):
    monkeypatch.setattr(pieces, "FULL_AFTER", 2)
    home = a_profile(tmp_path)
    chains = []
    for seed in range(4):
        change(home, seed)
        meta = take(home)
        chains.append((meta.pieces["chain"], bool(meta.pieces["needs"])))
    assert chains == [(0, False), (1, True), (2, True), (0, False)]


def test_an_error_while_it_is_taken_leaves_nothing(pc, tmp_path):
    home = a_profile(tmp_path)

    def broken(tar: tarfile.TarFile) -> None:
        tar.add(home, arcname="home")
        raise OSError("the disk went away")

    def broken_early(tar: tarfile.TarFile) -> None:
        raise OSError("the disk went away")

    for fill in (broken, broken_early):
        with pytest.raises(OSError, match="went away"):
            snapshots.take(*ITEM, "work", fill)
        assert list(snapshots.folder().item_dir(*ITEM).iterdir()) == []


def test_one_in_pieces_opens_by_hand_as_the_docs_say(pc, tmp_path):
    home = a_profile(tmp_path)
    take(home)
    change(home, 7)
    meta = take(home)
    text = (Path(__file__).resolve().parents[2] / "docs" / "snapshots.md").read_text()
    script = re.search(r"```python\n(# open-pieces\.py.*?)```", text, re.S)
    assert script, "docs/snapshots.md has the script"
    (tmp_path / "open-pieces.py").write_text(script[1])
    d = snapshots.folder().item_dir(*ITEM)
    for f in d.glob("*.gpg"):  # what `gpg -d FILE | zstd -d` gives
        if f.name.endswith((".list.gpg", ".pack.gpg")):
            with (tmp_path / f.name.removesuffix(".gpg")).open("wb") as out:

                def copy(fh, out=out) -> None:
                    out.write(fh.read())

                crypt.decrypt_stream(f, PASS, copy)
    subprocess.run(
        [sys.executable, tmp_path / "open-pieces.py", meta.id, "out.tar"], cwd=tmp_path, check=True
    )
    with tarfile.open(tmp_path / "out.tar") as tar:
        got = tar.extractfile("home/places.sqlite").read()
    assert got == (home / "places.sqlite").read_bytes()
    pack = tmp_path / f"{meta.id}.pack"
    pack.write_bytes(bytes(len(pack.read_bytes())))  # a wrong one under that name
    again = subprocess.run(
        [sys.executable, tmp_path / "open-pieces.py", meta.id, "bad.tar"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert again.returncode != 0 and "damaged" in again.stderr
