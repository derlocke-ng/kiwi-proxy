"""The snapshot folder: its layout, and how files get into it and out of it.

::

    <folder>/
      folder.json                   {"format": 1, "kind": "kiwi-snapshots", "id": …}
      check.gpg                     encrypted {"id": …, "salt": …}: proves a passphrase
      items/<key>/<sid>.meta.gpg    what the snapshot is (name, device, time, parent…)
      items/<key>/<sid>.snap.gpg    the data: tar, zstd, gpg
      items/<key>/<sid>.pack.gpg    in pieces (``pieces``): those this device's earlier
                                    snapshots of the item do not have
      items/<key>/<sid>.list.gpg    in pieces: its files, and where their pieces lie
      items/<key>/inuse-<device id>.gpg   "in use on lime since 14:00"

Nothing in a name says what it is: ``<key>`` is an HMAC of kind and item id under a
secret salt that only ``check.gpg`` holds, and ``<sid>`` is random. Kinds, names,
devices and times are inside the encrypted meta.

Files are written under a ``.part`` name and renamed when complete (the Nextcloud
client ignores ``*.part``), the data before its meta, so a meta in the folder means
the snapshot is complete on the device that made it. Files are never changed after
that: a new snapshot is a new pair, an old one is deleted. Sync clients then have
nothing to merge and nothing to make conflict copies of.

A pack outlives its snapshot for as long as later ones need it. Who may delete it must not
depend on what the others are doing meanwhile, perhaps away from the sync: so a device
builds only on packs it wrote itself, and deletes only those.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import shutil
import tarfile
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .. import paths
from . import crypt, pieces
from .errors import NotReady, SnapshotError

FORMAT = 2  # 1: every snapshot is whole. 2: some may be in pieces, which 1 cannot read
UNDO_FOR = 3  # snapshots an undo copy in pieces stays for at least, once pieces are off
WHOLE = 1  # what a folder is until someone turns pieces on for it
MARK = "kiwi-snapshots"
FOLDER_FILE = "folder.json"
CHECK_FILE = "check.gpg"
ITEMS = "items"
_SID = re.compile(r"^[0-9a-f]{16}$")
_META = ".meta.gpg"
_SNAP = ".snap.gpg"
# A name of its own: a version that cannot read pieces must not take a pack for a whole
# snapshot, and delete it with one, should it meet the files before the folder's format.
_PACK = ".pack.gpg"
_LIST = ".list.gpg"
_INUSE = "inuse-"


def _now() -> dt.datetime:
    # Microseconds: two snapshots of an item can come within one second (the copy
    # kept aside before a restore, then the next change).
    return dt.datetime.now(dt.UTC)


def heads(metas: list[Meta]) -> list[Meta]:
    """The newest snapshot of each line: not an ancestor of any other, and not one
    kept aside before a restore. `metas` newest first; so is the result."""
    lines = [m for m in metas if not m.aside]
    parents = {a for m in lines for a in m.ancestors}
    return [m for m in lines if m.id not in parents]


_ITEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


_ID = re.compile(r"[A-Za-z0-9-]{1,64}")  # a folder's or a device's: part of file names


def valid_item(item: str) -> bool:
    """One name, without a path: what an item's id has to be."""
    return isinstance(item, str) and _ITEM.fullmatch(item) is not None


def _replace_from_part(part: Path, final: Path) -> None:
    """The finished file under its name, and on the disk: what is deleted next may be what
    it replaces."""
    for path in (part, part.parent):
        fd = os.open(path, os.O_RDONLY)
        try:
            if path == part.parent:
                os.replace(part, final)
            os.fsync(fd)
        finally:
            os.close(fd)


@dataclass
class Meta:
    """One snapshot, as its encrypted meta file describes it."""

    id: str
    kind: str
    item: str
    name: str
    device: str
    device_id: str
    created: dt.datetime
    parent: str | None
    ancestors: list[str]  # parent first, then its parent…, at most ANCESTORS long
    size: int
    sha256: str
    app: str
    version: str
    extra: dict = field(default_factory=dict)
    aside: bool = False  # kept before a restore replaced it; never the line's head
    format: int = WHOLE
    # The order in which its device took it; that device's clock may have been set since.
    seq: int = 0
    # Of one in pieces: {"list": [size, sha256], "needs": {pack: [size, sha256]},
    # "full": bytes of all its files, "chain": snapshots since the last full one}.
    # `size` and `sha256` are its own pack's; size 0: it brought nothing new.
    pieces: dict | None = None

    @property
    def sent(self) -> int:
        """What this snapshot added to the folder."""
        return self.size + (self.pieces["list"][0] if self.pieces is not None else 0)

    @property
    def total(self) -> int:
        """What a device without any of it has to fetch."""
        needs = self.pieces["needs"].values() if self.pieces is not None else ()
        return self.sent + sum(size for size, _sha in needs)

    def to_json(self) -> bytes:
        d = asdict(self)
        d["created"] = self.created.isoformat()
        return json.dumps(d, sort_keys=True).encode()

    @classmethod
    def from_json(cls, data: bytes | str) -> Meta:
        d = json.loads(data)
        d["created"] = dt.datetime.fromisoformat(d["created"])
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in known})


# Long: one device's newest snapshot stays while another one goes on, and must be known as
# past for as long. Those still in the folder come first (`take`), should it ever be full.
ANCESTORS = 1000


def _digest(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(crypt.CHUNK):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def _intact(path: Path, size: int, sha: str) -> bool:
    try:
        got = _digest(path)
    except OSError:
        return False
    return got[0] == size and hmac.compare_digest(got[1], sha)


class _Base:
    """What a new snapshot of an item can build on: the last one this device wrote. Only
    packs that are here and undamaged: a new snapshot never leans on a file that is lost,
    but writes its pieces again."""

    def __init__(self, folder: Folder, kind: str, item: str, device_id: str) -> None:
        self._folder, self._of, self._device_id = folder, (kind, item), device_id
        self.packs: dict[str, list] = {}  # pack -> [size, sha256]
        self.chain = 0

    def listing(self) -> pieces.Listing | None:
        # by what this device noted, not by its id alone: a copy of it has that too
        own = _Own.load(self._folder, *self._of).snaps
        metas = [
            m
            for m in self._folder.metas(*self._of)
            if m.pieces is not None and m.device_id == self._device_id and m.id in own
        ]
        metas.sort(key=_by_its_device, reverse=True)
        directory = self._folder.item_dir(*self._of)
        for meta in metas[:2]:
            assert meta.pieces is not None
            try:
                path = directory / f"{meta.id}{_LIST}"
                if not _intact(path, *meta.pieces["list"]):
                    continue
                found = pieces.read_listing(path, self._folder._pass(), meta.id)
            except SnapshotError:
                continue
            described = dict(meta.pieces["needs"])
            if meta.sha256:
                described[meta.id] = [meta.size, meta.sha256]
            keep = {
                p
                for p in pieces.worth_keeping(found, meta.pieces["chain"])
                if p in described and _intact(directory / f"{p}{_PACK}", *described[p])
            }
            self.packs = {p: list(described[p]) for p in keep}
            self.chain = meta.pieces["chain"]
            found.where = {h: at for h, at in found.where.items() if at[0] in keep}
            return found
        return None


def _by_its_device(meta: Meta) -> tuple[int, dt.datetime]:
    """The order of one device's snapshots."""
    return (meta.seq, meta.created)


@dataclass
class Device:
    """One that wrote into the folder. Its name is a label; two can have the same."""

    id: str
    name: str
    last: dt.datetime
    size: int = 0
    items: set[tuple[str, str]] = field(default_factory=set)


@dataclass
class _Own:
    """What this device wrote of an item, kept on this device: how many snapshots; the ids
    whose pack or list may still be in the folder; and, of the snapshots in pieces it has not
    deleted, the packs each needs. One of those that is not in the folder has not arrived
    (again) yet: that is no reason to delete what it needs."""

    file: Path
    seq: int = 0
    files: list[str] = field(default_factory=list)
    snaps: dict[str, list[str]] = field(default_factory=dict)

    @staticmethod
    def root(folder: Folder) -> Path:
        return paths.data_dir() / "snapshot-own" / folder.id

    @classmethod
    def load(cls, folder: Folder, kind: str, item: str) -> _Own:
        # by its key, never its name: that can come from a snapshot somebody else wrote
        file = cls.root(folder) / f"{folder.key(kind, item)}.json"
        try:
            d = json.loads(file.read_text())
            return cls(
                file,
                int(d["seq"]),
                [s for s in d["files"] if _SID.match(s)],
                {s: list(needs) for s, needs in d["snaps"].items() if _SID.match(s)},
            )
        except (OSError, ValueError, KeyError, TypeError):
            return cls(file)

    def save(self) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        part = self.file.with_name(self.file.name + ".part")
        part.write_text(json.dumps({"seq": self.seq, "files": self.files, "snaps": self.snaps}))
        _replace_from_part(part, self.file)


class Folder:
    """A snapshot folder. Open with :meth:`at` or :meth:`create`; nothing in it can
    be read or written before :meth:`unlock`."""

    # Verified passphrases and salts in this process, per folder id: unlocking costs
    # a gpg call, and a window asks every few seconds.
    _unlocked: dict[str, tuple[str, str]] = {}

    def __init__(self, path: Path, folder_id: str) -> None:
        self.path = path
        self.id = folder_id
        self.format = WHOLE
        # New snapshots are written in pieces. Said in the folder, so for every device.
        self.in_pieces = False
        self._passphrase: str | None = None
        self._salt: bytes | None = None
        self.unreadable: list[Path] = []

    # ----------------------------------------------------------------- open
    @classmethod
    def at(cls, path: Path) -> Folder | None:
        """The snapshot folder at `path`, or None when there is none (yet)."""
        marker = path / FOLDER_FILE
        if not marker.is_file():
            return None
        try:
            info = json.loads(marker.read_text())
        except (OSError, ValueError) as exc:
            raise SnapshotError(f"{marker} is not readable: {exc}") from exc
        if info.get("kind") != MARK or not _ID.fullmatch(str(info.get("id") or "")):
            raise SnapshotError(f"{path} holds a folder.json that is not a kiwi snapshot folder's")
        if int(info.get("format", 0)) > FORMAT:
            raise SnapshotError(
                f"{path} was made by a newer version (format {info['format']}); update the app"
            )
        folder = cls(path, info["id"])
        folder.format = int(info.get("format", WHOLE))
        folder.in_pieces = folder.format >= FORMAT and bool(info.get("pieces"))
        return folder

    def set_pieces(self, on: bool) -> None:
        """Write new snapshots in pieces, or whole again. On makes the folder format 2:
        an app that cannot read pieces then says to update, instead of taking such a
        snapshot for damaged. Off: format 1 again once no snapshot is in pieces."""
        self.in_pieces = on
        self._mark(FORMAT if on else self.format)
        if not on:
            self._settle()

    def _mark(self, number: int) -> None:
        marker = self.path / FOLDER_FILE
        info = json.loads(marker.read_text())
        wanted = {k: v for k, v in info.items() if k != "pieces"} | {"format": number}
        if self.in_pieces:
            wanted["pieces"] = True
        self.format = number
        if wanted == info:
            return
        # a name of its own: two apps can do this at once
        part = self.path / f"{FOLDER_FILE}.{os.urandom(4).hex()}.part"
        part.write_text(json.dumps(wanted) + "\n")
        _replace_from_part(part, marker)

    def _settle(self) -> None:
        """The folder's format says what is in it. Back to 1 when pieces are off and none
        is left; to 2 when a device that did not know yet has written one since."""
        now = Folder.at(self.path)  # not what it said when this began: see `set_pieces`
        if now is None or now.in_pieces or not self.unlocked:
            return
        before = len(self.unreadable)
        some = any(m.pieces is not None for m in self.metas())
        if some and now.format < FORMAT:
            now._mark(FORMAT)
        elif not some and now.format >= FORMAT and len(self.unreadable) == before:
            now._mark(WHOLE)

    @classmethod
    def create(cls, path: Path, passphrase: str) -> Folder:
        """Make `path` a new snapshot folder, encrypted with `passphrase`."""
        if (path / FOLDER_FILE).exists():
            raise SnapshotError(f"{path} is a snapshot folder already")
        if (path / CHECK_FILE).exists() or (path / ITEMS).exists():
            raise NotReady(
                f"{path} is a snapshot folder that has not fully arrived yet "
                f"({FOLDER_FILE} is missing); wait for the sync to finish"
            )
        if path.exists() and any(p for p in path.iterdir() if not p.name.startswith(".")):
            raise SnapshotError(f"{path} is not empty; choose an empty or a new folder")
        path.mkdir(parents=True, exist_ok=True)
        folder_id = os.urandom(16).hex()
        salt = os.urandom(32).hex()
        part = path / (CHECK_FILE + ".part")
        crypt.encrypt_bytes(json.dumps({"id": folder_id, "salt": salt}).encode(), part, passphrase)
        _replace_from_part(part, path / CHECK_FILE)
        marker = path / (FOLDER_FILE + ".part")
        marker.write_text(json.dumps({"format": WHOLE, "kind": MARK, "id": folder_id}) + "\n")
        _replace_from_part(marker, path / FOLDER_FILE)
        (path / ITEMS).mkdir(exist_ok=True)
        folder = cls(path, folder_id)
        folder._set_unlocked(passphrase, salt)
        return folder

    def unlock(self, passphrase: str) -> None:
        """Check `passphrase` against check.gpg; raises BadPassphrase."""
        known = Folder._unlocked.get(self.id)
        if known and known[0] == passphrase:
            self._set_unlocked(*known)
            return
        check = self.path / CHECK_FILE
        if not check.is_file():
            raise SnapshotError(f"{check} is missing; the folder is not complete (still syncing?)")
        info = json.loads(crypt.decrypt_bytes(check, passphrase))
        if info.get("id") != self.id:
            raise SnapshotError("check.gpg belongs to another snapshot folder")
        self._set_unlocked(passphrase, info["salt"])
        shutil.rmtree(paths.cache_dir() / "snapshot-meta" / self.id, ignore_errors=True)

    def _set_unlocked(self, passphrase: str, salt: str) -> None:
        self._passphrase = passphrase
        self._salt = bytes.fromhex(salt)
        Folder._unlocked[self.id] = (passphrase, salt)

    @classmethod
    def forget_unlocked(cls, folder_id: str | None = None) -> None:
        if folder_id is None:
            cls._unlocked.clear()
        else:
            cls._unlocked.pop(folder_id, None)

    @property
    def unlocked(self) -> bool:
        return self._passphrase is not None

    def _pass(self) -> str:
        if self._passphrase is None:
            raise SnapshotError("the snapshot folder is locked")
        return self._passphrase

    # ---------------------------------------------------------------- layout
    def key(self, kind: str, item: str) -> str:
        if self._salt is None:
            raise SnapshotError("the snapshot folder is locked")
        return hmac.new(self._salt, f"{kind}:{item}".encode(), hashlib.sha256).hexdigest()[:32]

    def item_dir(self, kind: str, item: str) -> Path:
        return self.path / ITEMS / self.key(kind, item)

    def _cache_dir(self) -> Path:
        # not "snapshot-meta": a version before pieces left their part out of what it kept
        return paths.cache_dir() / "snapshot-meta-2" / self.id

    def snap_file(self, meta: Meta) -> Path:
        return self.item_dir(meta.kind, meta.item) / f"{meta.id}{_SNAP}"

    def meta_file(self, meta: Meta) -> Path:
        return self.item_dir(meta.kind, meta.item) / f"{meta.id}{_META}"

    # ----------------------------------------------------------------- write
    def write(self, *, kind: str, item: str, device_id: str, fill, **about) -> Meta:
        """Write one snapshot: the archive `fill` makes, then its meta. `about`: the other
        fields of `Meta`. `fill` must be able to do it twice. Every file of it was in the
        folder and undamaged when this returns."""
        base = _Base(self, kind, item, device_id) if self.in_pieces else None
        for build_on in (base.listing if base else None, lambda: None):
            meta = self._write(kind, item, device_id, fill, base, build_on, about)
            if self.meta_file(meta).exists() and self._all_intact(meta):
                return meta
            # a file of it went meanwhile (a sync client): once more, on its own
            self.remove(meta)
            for kind_ in (_PACK, _LIST):
                (self.item_dir(kind, item) / f"{meta.id}{kind_}").unlink(missing_ok=True)
            if base is None:
                break
            base = _Base(self, kind, item, device_id)
        raise SnapshotError(f"the snapshot of {meta.name} was deleted while it was written")

    def _write(
        self,
        kind: str,
        item: str,
        device_id: str,
        fill: Callable[[tarfile.TarFile], None],
        base: _Base | None,
        build_on: Callable[[], pieces.Listing | None] | None,
        about: dict,
    ) -> Meta:
        passphrase = self._pass()
        directory = self.item_dir(kind, item)
        directory.mkdir(parents=True, exist_ok=True)
        sid = os.urandom(8).hex()
        own = _Own.load(self, kind, item)
        mine = [m.seq for m in self.metas(kind, item) if m.device_id == device_id]
        own.seq = max([own.seq, *mine]) + 1
        if base is not None:
            own.files.append(sid)
        own.save()  # before the files: what is there and not noted is never cleaned up
        final = {kind_: directory / f"{sid}{kind_}" for kind_ in (_SNAP, _PACK, _LIST, _META)}
        part = {kind_: directory / f"{sid}{kind_}.part" for kind_ in final}
        try:
            written = pieces.write(part[_SNAP], sid, passphrase, fill, build_on if base else None)
            size, sha = _digest(part[_SNAP]) if written.pack else (0, "")
            described = None
            if written.listing is not None:
                assert base is not None
                pieces.write_listing(part[_LIST], passphrase, written.listing, sid)
                described = {
                    "list": list(_digest(part[_LIST])),
                    "needs": {p: base.packs[p] for p in written.listing.packs if p != sid},
                    "full": sum(f["size"] for f in written.listing.files),
                    "chain": base.chain + 1 if set(written.listing.packs) - {sid} else 0,
                }
            meta = Meta(
                id=sid,
                kind=kind,
                item=item,
                device_id=device_id,
                created=_now(),
                size=size,
                sha256=sha,
                format=WHOLE if described is None else FORMAT,
                pieces=described,
                seq=own.seq,
                **about,
            )
            crypt.encrypt_bytes(meta.to_json(), part[_META], passphrase)
            if written.pack:
                _replace_from_part(part[_SNAP], final[_SNAP if described is None else _PACK])
            if described is not None:
                _replace_from_part(part[_LIST], final[_LIST])
            _replace_from_part(part[_META], final[_META])  # the last: now it is a snapshot
            if described is not None:
                own.snaps[sid] = list(described["needs"])
                own.save()
                self._settle_after_writing()
        except BaseException:
            for leftover in (final[_META], *part.values(), *final.values()):
                leftover.unlink(missing_ok=True)
            if own.snaps.pop(sid, None) is not None:
                own.save()
            raise
        self._cache_put(meta)
        return meta

    def _settle_after_writing(self) -> None:
        """Another device may have turned pieces off meanwhile, and the folder be format 1
        again: not while this snapshot is in it."""
        now = Folder.at(self.path)
        if now is not None and now.format < FORMAT:
            now._mark(FORMAT)

    # ------------------------------------------------------------------ read
    def _cache_get(self, sid: str) -> Meta | None:
        path = self._cache_dir() / f"{sid}.json"
        try:
            return Meta.from_json(path.read_text())
        except (OSError, ValueError, TypeError, KeyError):
            return None

    def _cache_put(self, meta: Meta) -> None:
        """Best effort, and safe when two threads or apps read the folder at once: each
        writes a file of its own. With one name, the second found its file gone, and
        its whole listing failed."""
        directory = self._cache_dir()
        with contextlib.suppress(OSError):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp = tempfile.mkstemp(prefix=f"{meta.id}.", suffix=".tmp", dir=directory)
            with os.fdopen(fd, "wb") as f:
                f.write(meta.to_json())
            os.replace(tmp, directory / f"{meta.id}.json")

    def _cache_drop(self, sid: str) -> None:
        (self._cache_dir() / f"{sid}.json").unlink(missing_ok=True)

    def metas(self, kind: str | None = None, item: str | None = None) -> list[Meta]:
        """Every complete snapshot in the folder (or of one item), newest first.

        Metas never change, so a decrypted one is cached in the cache directory; the
        rest are decrypted several at a time (a new device reads them all once)."""
        passphrase = self._pass()
        if item is not None and kind is not None:
            directories = [self.item_dir(kind, item)]
        else:
            root = self.path / ITEMS
            directories = sorted(d for d in root.iterdir() if d.is_dir()) if root.is_dir() else []
        found: list[Meta] = []
        pending: list[tuple[Path, Path]] = []
        for directory in directories:
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                name = entry.name
                if not name.endswith(_META) or not _SID.match(name[: -len(_META)]):
                    continue  # a .part, a sync client's conflict copy, anything else
                sid = name[: -len(_META)]
                cached = self._cache_get(sid)
                if cached is not None and valid_item(cached.item):
                    found.append(cached)
                else:
                    pending.append((directory, entry))

        def read(job: tuple[Path, Path]) -> Meta | None:
            directory, entry = job
            try:
                meta = Meta.from_json(crypt.decrypt_bytes(entry, passphrase))
            except (SnapshotError, ValueError, TypeError, KeyError):
                self.unreadable.append(entry)
                return None
            if self.key(meta.kind, meta.item) != directory.name or meta.id != entry.name[:16]:
                self.unreadable.append(entry)  # a file moved to where it does not belong
                return None
            if not valid_item(meta.item) or not all(
                map(_ID.fullmatch, (meta.kind, meta.device_id))
            ):
                self.unreadable.append(entry)
                return None
            if not all(_SID.match(p) for p in (meta.pieces or {"needs": ()})["needs"]):
                self.unreadable.append(entry)  # no app of ours wrote that
                return None
            self._cache_put(meta)
            return meta

        def known_format() -> None:
            """Another device's folder.json won over the one that said so: an older app must
            not take this folder for one it can write to."""
            if self.format < FORMAT and any(m.pieces is not None for m in found):
                self.format = FORMAT
                now = Folder.at(self.path)
                if now is not None and now.format < FORMAT:
                    now._mark(FORMAT)

        if pending:
            with ThreadPoolExecutor(max_workers=min(8, len(pending))) as pool:
                found += [m for m in pool.map(read, pending) if m is not None]
        known_format()
        if kind is not None:
            found = [m for m in found if m.kind == kind]
        if item is not None:
            found = [m for m in found if m.item == item]
        return sorted(found, key=lambda m: (m.created, m.id), reverse=True)

    def _parts(self, meta: Meta) -> list[tuple[Path, int, str]]:
        """Every file the snapshot consists of: (file, size, sha256)."""
        directory = self.item_dir(meta.kind, meta.item)
        if meta.pieces is None:
            return [(self.snap_file(meta), meta.size, meta.sha256)]
        packs = dict(meta.pieces["needs"])
        if meta.sha256:
            packs[meta.id] = [meta.size, meta.sha256]
        return [(directory / f"{meta.id}{_LIST}", *meta.pieces["list"])] + [
            (directory / f"{p}{_PACK}", *of) for p, of in packs.items()
        ]

    def _all_intact(self, meta: Meta) -> bool:
        return all(_intact(path, size, sha) for path, size, sha in self._parts(meta))

    def ready(self, meta: Meta) -> bool:
        """Its data is here and as large as it should be (a sync client may still be
        bringing it)."""
        try:
            return all(path.stat().st_size == size for path, size, _sha in self._parts(meta))
        except OSError:
            return False

    def extract(self, meta: Meta, dest: Path) -> None:
        """Unpack a snapshot into `dest`, after checking its files are the ones the
        meta describes."""
        if not self.ready(meta):
            raise NotReady(
                f"the snapshot of {meta.name} from {meta.device} has not fully arrived yet; "
                "wait for the sync to finish"
            )
        damaged = SnapshotError(f"the snapshot of {meta.name} from {meta.device} is damaged")
        if not self._all_intact(meta):
            raise damaged
        if meta.pieces is None:
            crypt.decrypt_tar(self.snap_file(meta), self._pass(), dest)
            return
        directory = self.item_dir(meta.kind, meta.item)
        listing = pieces.read_listing(directory / f"{meta.id}{_LIST}", self._pass(), meta.id)
        if set(listing.packs) != set(meta.pieces["needs"]) | ({meta.id} if meta.sha256 else set()):
            raise damaged
        packs = {p: directory / f"{p}{_PACK}" for p in listing.packs}
        dest.parent.mkdir(parents=True, exist_ok=True)
        # beside `dest`: the packs are as large as what is restored, and as private
        with tempfile.TemporaryDirectory(prefix=".packs-", dir=dest.parent) as scratch:
            pieces.extract(listing, packs, self._pass(), dest, Path(scratch))

    # ---------------------------------------------------------------- remove
    def remove(self, meta: Meta) -> None:
        """Delete a snapshot. What it wrote in pieces is its device's to delete (`_clean`):
        that device alone knows whether it still builds on it."""
        self.meta_file(meta).unlink(missing_ok=True)  # the meta first: no half snapshot
        if meta.pieces is None:
            self.snap_file(meta).unlink(missing_ok=True)
        else:
            own = _Own.load(self, meta.kind, meta.item)
            if own.snaps.pop(meta.id, None) is not None:
                own.save()
        self._cache_drop(meta.id)

    def _clean(self, kind: str, item: str) -> None:
        """Delete the packs and lists this device wrote that no snapshot needs any more.
        No other device builds on them, so nothing can need them that is not seen here."""
        own = _Own.load(self, kind, item)
        if not own.files:
            return
        directory = self.item_dir(kind, item)
        before = len(self.unreadable)
        metas = self.metas(kind, item)
        if len(self.unreadable) > before:
            return  # a snapshot that cannot be read may need any of them
        noted = (list(own.files), dict(own.snaps))
        gone = [
            sid
            for sid in own.snaps  # deleted with the whole item, on another device
            if not any((directory / f"{sid}{kind_}").exists() for kind_ in (_META, _LIST, _PACK))
        ]
        for sid in gone:
            del own.snaps[sid]
        for m in metas:  # cut off after it was in the folder, before it was noted
            if m.pieces is not None and m.id in own.files:
                own.snaps.setdefault(m.id, list(m.pieces["needs"]))
        needed = {p for m in metas if m.pieces is not None for p in m.pieces["needs"]}
        needed |= {p for needs in own.snaps.values() for p in needs}
        left = []
        for sid in own.files:
            if sid in own.snaps or (directory / f"{sid}{_META}").exists():
                left.append(sid)
                continue
            (directory / f"{sid}{_LIST}").unlink(missing_ok=True)
            if sid in needed:
                left.append(sid)
            else:
                (directory / f"{sid}{_PACK}").unlink(missing_ok=True)
        if (left, own.snaps) != noted:
            own.files = left
            own.save()

    def prune(self, kind: str, item: str, keep: int, protect: tuple[str, ...] = ()) -> list[Meta]:
        """Delete all but `keep` snapshots of an item, of those in pieces only this device's
        own: so whatever is in the folder in pieces belongs to a device that is known. These
        always stay, also when they are more than `keep`: the newest of every line (whatever
        two devices' clocks say), each device's newest copy kept aside before a restore (the
        way back, and the only copy of what was there), this device's newest one in pieces
        (what its next one builds on), and the ids in `protect`. Then the newest others."""
        metas = self.metas(kind, item)
        own = set(_Own.load(self, kind, item).files)
        mine = [m for m in metas if m.pieces is None or m.id in own]
        keepers = {m.id for m in heads(metas)} | set(protect)
        newest: dict[tuple[str, str], Meta] = {}
        for meta in sorted(metas, key=_by_its_device):
            if meta.aside:
                newest["aside", meta.device_id] = meta
            if meta.pieces is not None and meta.id in own and self.in_pieces:
                newest["pieces", meta.device_id] = meta
        if not self.in_pieces:
            # An undo copy in pieces is given up once this device has gone on for a while:
            # else the folder never gets back to what an older version can read.
            for key, meta in list(newest.items()):
                last = max(m.seq for m in metas if m.device_id == key[1])
                if meta.pieces is not None and last - meta.seq >= max(keep, UNDO_FOR):
                    del newest[key]
        keepers |= {m.id for m in newest.values()}
        keepers &= {m.id for m in mine}
        for meta in mine:
            if len(keepers) >= max(keep, 1):
                break
            keepers.add(meta.id)
        old = [m for m in mine if m.id not in keepers]
        for meta in old:
            self.remove(meta)
        self._clean(kind, item)
        self._settle()
        return old

    # --------------------------------------------------------------- devices
    def is_somebody_else(self, kind: str, item: str, device_id: str) -> bool:
        """There is a snapshot in pieces under this device's id that it did not write: the
        id is in use twice (a cloned disk), or this device forgot what it wrote (restored
        from a backup). Two devices must never clean up after one another."""
        own = set(_Own.load(self, kind, item).files)
        return any(
            m.pieces is not None and m.device_id == device_id and m.id not in own
            for m in self.metas(kind, item)
        )

    def forget_own(self) -> None:
        """What was written so far is another device's from now on."""
        shutil.rmtree(_Own.root(self), ignore_errors=True)

    def devices(self) -> list[Device]:
        """Who wrote what is in the folder, the last one to write first."""
        found: dict[str, Device] = {}
        files: dict[str, dict[Path, int]] = {}
        for meta in self.metas():  # newest first
            device = found.setdefault(
                meta.device_id, Device(meta.device_id, meta.device, meta.created)
            )
            device.items.add((meta.kind, meta.item))
            sizes = files.setdefault(meta.device_id, {})
            sizes |= {path: size for path, size, _sha in self._parts(meta)}
        for device_id, sizes in files.items():
            found[device_id].size = sum(sizes.values())
        return list(found.values())

    def forget_device(self, kind: str, item: str, device_id: str) -> list[Meta]:
        """Delete what a device wrote of an item, for one that is gone for good. Its
        snapshots that are the newest of their line stay, with all they need, and are
        returned: nobody else has that copy. All of it stays when a snapshot cannot be read or
        a newer copy is not complete here (yet). Were the device to come back, it would find
        its packs gone and write all of it again."""
        before = len(self.unreadable)
        metas = self.metas(kind, item)
        theirs = [m for m in metas if m.device_id == device_id]
        newest = {m.id for m in heads(metas)}
        if len(self.unreadable) > before or not all(
            self.ready(m) for m in heads(metas) if m.device_id != device_id
        ):
            return theirs
        stay = [m for m in theirs if m.id in newest]
        going = [m for m in theirs if m.id not in newest]
        gone = {m.id for m in going}
        left = [m for m in metas if m.id not in gone]
        needed = {m.id for m in left} | {
            p for m in left if m.pieces is not None for p in m.pieces["needs"]
        }
        directory = self.item_dir(kind, item)
        for meta in going:
            self.remove(meta)
            if meta.pieces is None:
                continue
            (directory / f"{meta.id}{_LIST}").unlink(missing_ok=True)
            for pack in {meta.id, *meta.pieces["needs"]} - needed:
                (directory / f"{pack}{_PACK}").unlink(missing_ok=True)
        (directory / f"{_INUSE}{device_id}.gpg").unlink(missing_ok=True)
        return stay

    def forget(self, kind: str, item: str) -> int:
        """Delete every snapshot of an item; returns how many there were."""
        metas = self.metas(kind, item)
        for meta in metas:
            self._cache_drop(meta.id)
        shutil.rmtree(self.item_dir(kind, item), ignore_errors=True)
        return len(metas)

    # ----------------------------------------------------------------- in use
    def mark_in_use(self, kind: str, item: str, device_id: str, device: str) -> None:
        directory = self.item_dir(kind, item)
        directory.mkdir(parents=True, exist_ok=True)
        part = directory / f"{_INUSE}{device_id}.gpg.part"
        body = {"device": device, "since": _now().isoformat()}
        crypt.encrypt_bytes(json.dumps(body).encode(), part, self._pass())
        _replace_from_part(part, directory / f"{_INUSE}{device_id}.gpg")

    def clear_in_use(self, kind: str, item: str, device_id: str) -> None:
        (self.item_dir(kind, item) / f"{_INUSE}{device_id}.gpg").unlink(missing_ok=True)

    def in_use_elsewhere(
        self, kind: str, item: str, device_id: str
    ) -> list[tuple[str, dt.datetime]]:
        """Other devices that say they are using the item: (device, since)."""
        return [mark for _path, mark in self._marks_elsewhere(kind, item, device_id)]

    def drop_in_use(
        self, kind: str, item: str, device_id: str, seen: list[tuple[str, dt.datetime]]
    ) -> None:
        """Remove the marks in `seen` that other devices left (one that crashed never
        does it itself). A mark made since is another use of the item, and stays."""
        for path, mark in self._marks_elsewhere(kind, item, device_id):
            if mark in seen:
                path.unlink(missing_ok=True)

    def _marks_elsewhere(
        self, kind: str, item: str, device_id: str
    ) -> list[tuple[Path, tuple[str, dt.datetime]]]:
        directory = self.item_dir(kind, item)
        out: list[tuple[Path, tuple[str, dt.datetime]]] = []
        if not directory.is_dir():
            return out
        for entry in directory.glob(f"{_INUSE}*.gpg"):
            if entry.name == f"{_INUSE}{device_id}.gpg":
                continue
            try:
                body = json.loads(crypt.decrypt_bytes(entry, self._pass()))
                since = dt.datetime.fromisoformat(body["since"])
                out.append((entry, (body["device"], since)))
            except (SnapshotError, ValueError, KeyError):
                continue
        return out
