"""Snapshots in pieces: a big item's snapshot writes only what changed, and comes back
the same on another device; late, damaged and deleted files harm nothing."""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import tarfile
import time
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
    # and titan builds on what lime wrote
    change(tmp_path / "there", 8, MB)
    third = take(tmp_path / "there")
    assert third.size < 200_000 and first.id in third.pieces["needs"]
    assert snapshots.relation(*ITEM, here=True).state == "same"
    pc("lime")
    assert snapshots.relation(*ITEM, here=True).state == "folder_newer"
    assert tree(bring(third.id, tmp_path / "back", here=True)) == tree(tmp_path / "there")


def test_nothing_new_writes_no_pack(pc, tmp_path):
    home = a_profile(tmp_path)
    take(home)
    again = take(home)
    assert again.size == 0 and len(files("snap")) == 1 and len(files("list")) == 2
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
        "first pack": d / f"{first.id}.snap.gpg",
        "own pack": d / f"{second.id}.snap.gpg",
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
    pack = snapshots.folder().snap_file(first)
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


def test_packs_stay_while_needed_and_go_two_weeks_after(pc, tmp_path, monkeypatch):
    snapshots.save_settings(snapshots.load_settings().model_copy(update={"keep": 1}))
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    second = take(home)
    assert len(files("meta")) == len(files("list")) == 1, "the first snapshot is gone"
    assert len(files("snap")) == 2, "its pack is not: the second needs it"
    (home / "places.sqlite").write_bytes(noise(5 * MB, 99))  # nothing of it is left
    third = take(home)
    assert set(third.pieces["needs"]) <= {second.id, first.id}
    assert tree(bring(third.id, tmp_path / "there", here=True)) == tree(home)
    unneeded = {first.id, second.id} - set(third.pieces["needs"])
    assert unneeded
    d = snapshots.folder().item_dir(*ITEM)
    assert all((d / f"{s}.snap.gpg").exists() for s in unneeded), "another device may need it"
    now = time.time
    monkeypatch.setattr(FOLDER_MODULE.time, "time", lambda: now() + 13 * 86400)
    snapshots.folder().prune(*ITEM, 1)
    assert all((d / f"{s}.snap.gpg").exists() for s in unneeded)
    monkeypatch.setattr(FOLDER_MODULE.time, "time", lambda: now() + 15 * 86400)
    strange = d / f"{'ab' * 8}.meta.gpg"
    strange.write_bytes(b"cannot be read here")
    snapshots.folder().prune(*ITEM, 1)
    assert all((d / f"{s}.snap.gpg").exists() for s in unneeded), "it may need them"
    strange.unlink()
    snapshots.folder().prune(*ITEM, 1)
    assert not any((d / f"{s}.snap.gpg").exists() for s in unneeded)
    assert tree(bring(third.id, tmp_path / "again", here=True)) == tree(home)


def test_a_pack_lost_to_another_device_is_written_again(pc, tmp_path):
    home = a_profile(tmp_path)
    first = take(home)
    change(home, 7)
    second = take(home)
    assert snapshots.relation(*ITEM, here=True).state == "same"
    snapshots.folder().snap_file(first).unlink()  # titan, long offline, deleted it
    assert not snapshots.folder().ready(second)
    assert snapshots.relation(*ITEM, here=True).state == "changed_here", "so the app takes one"
    third = snapshots.take(*ITEM, "work", fill_from(home))
    assert snapshots.folder().ready(third) and first.id not in third.pieces["needs"]
    pc("titan")
    assert tree(bring(third.id, tmp_path / "there")) == tree(home)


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
        if f.name.endswith((".list.gpg", ".snap.gpg")):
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
