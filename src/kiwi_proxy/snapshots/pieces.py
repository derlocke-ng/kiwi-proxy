"""Snapshots in pieces: only what changed is written.

The archive an app makes is taken apart: every file in it is cut into pieces of
``PIECE`` bytes at fixed offsets (a database changes some of its pages in place, so
its other pieces stay the same). A snapshot is then

    <sid>.pack.gpg   its *pack*: the pieces no pack it can build on has yet, one after
                     the other
    <sid>.list.gpg   its *list*: every file with its mode, time and pieces, and where
                     each piece lies: which pack, at which offset

and it needs the packs of earlier snapshots of the same item by the same device for the
rest. Those stay in the folder for as long as a snapshot needs them. Files are still never
changed.

What a restore gets is an ordinary tar stream again, put together from the list and the
packs, so an app sees no difference, and unpacking follows the same rules.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from . import crypt
from .errors import SnapshotError

# Measured on a LibreWolf profile of 614 MB (2026-12-26): after a little use, 64 kB
# pieces send 11 to 13 MB, 256 kB ones 24 to 30, 1 MB ones 63 to 73.
PIECE = 64 << 10
SMALL = 4 << 20  # an archive up to this size is written whole, in one file
# When a pack is not built on any more, and what is still used of it is written again:
MOSTLY_UNUSED = 0.5  # less than half of it is in use
MANY = 24  # that many packs make a restore slow: the small ones are brought together
FULL_AFTER = 100  # snapshots in a row that build on one another

_FIELDS = ("name", "mode", "uid", "gid", "mtime", "linkname", "uname", "gname")


@dataclass
class Listing:
    """What a list file holds."""

    files: list[dict] = field(default_factory=list)
    # piece (its sha256) -> (pack, offset, length)
    where: dict[str, tuple[str, int, int]] = field(default_factory=dict)
    packs: dict[str, int] = field(default_factory=dict)  # pack -> bytes in it, unpacked

    def used(self) -> dict[str, int]:
        """How many bytes of each pack this snapshot uses."""
        out = dict.fromkeys(self.packs, 0)
        for pack, _offset, length in self.where.values():
            out[pack] += length
        return out

    def to_json(self, sid: str) -> bytes:
        packs = list(self.packs)
        number = {pack: i for i, pack in enumerate(packs)}
        place = {piece: i for i, piece in enumerate(self.where)}
        return json.dumps(
            {
                "id": sid,
                "packs": [[pack, self.packs[pack]] for pack in packs],
                "pieces": [[h, number[p], at, n] for h, (p, at, n) in self.where.items()],
                "files": [f | {"pieces": [place[h] for h in f["pieces"]]} for f in self.files],
            },
            separators=(",", ":"),
        ).encode()

    @classmethod
    def from_json(cls, data: bytes, sid: str) -> Listing:
        doc = json.loads(data)
        if doc["id"] != sid:
            raise ValueError("it is another snapshot's")
        packs = {pack: size for pack, size in doc["packs"]}
        names = list(packs)
        pieces = [(h, (names[p], at, n)) for h, p, at, n in doc["pieces"]]
        files = [f | {"pieces": [pieces[i][0] for i in f["pieces"]]} for f in doc["files"]]
        return cls(files, dict(pieces), packs)


def worth_keeping(base: Listing, chain: int) -> set[str]:
    """The packs of `base` (the snapshot this copy came from) a new one builds on."""
    if chain >= FULL_AFTER:
        return set()
    used, total = base.used(), sum(base.used().values())
    keep = {p for p, size in base.packs.items() if used[p] and used[p] >= size * MOSTLY_UNUSED}
    if len(keep) >= MANY:
        keep = {p for p in keep if used[p] >= total / 10}
    return keep


# --------------------------------------------------------------------- a pipe
@contextmanager
def _fed(feed: Callable[[BinaryIO], None]) -> Iterator[BinaryIO]:
    """What `feed` writes, as a stream to read. An error in `feed` is raised here, and
    `feed` ends when the reader stops early."""
    r, w = os.pipe()
    failed: list[BaseException] = []

    def run() -> None:
        try:
            with os.fdopen(w, "wb") as out:
                feed(out)
        except BaseException as exc:  # noqa: BLE001 - raised on the reader's side
            failed.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    reader = os.fdopen(r, "rb")
    try:
        yield reader
    except BaseException as exc:
        reader.close()
        thread.join()
        # the stream that broke off is what `feed` left behind when it failed
        if failed and not isinstance(failed[0], BrokenPipeError):
            raise failed[0] from exc
        raise
    reader.close()
    thread.join()
    if failed:
        raise failed[0]


class _Rejoined(io.RawIOBase):
    """The bytes read ahead, then the rest of the stream."""

    def __init__(self, ahead: bytes, rest: BinaryIO) -> None:
        self._ahead, self._rest = memoryview(ahead), rest

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self._ahead:
            n = min(len(buffer), len(self._ahead))
            buffer[:n] = self._ahead[:n]
            self._ahead = self._ahead[n:]
            return n
        data = self._rest.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


# --------------------------------------------------------------------- write
@dataclass
class Written:
    listing: Listing | None  # None: small, the pack is the whole archive
    pack: bool = True  # False: nothing new, there is no pack


def write(
    pack: Path,
    sid: str,
    passphrase: str,
    fill: Callable[[tarfile.TarFile], None],
    base: Callable[[], Listing | None] | None,
) -> Written:
    """Write the archive `fill` makes into `pack`: whole when it is small or without a
    `base`, else the pieces `base` does not have (it is asked only then; its packs are
    those that may be built on)."""
    if base is None:
        crypt.encrypt_tar(pack, passphrase, fill)
        return Written(None)
    with _fed(lambda fh: crypt.write_tar(fh, fill)) as stream:
        ahead = _read_up_to(stream, SMALL + 1)
        if len(ahead) <= SMALL:
            crypt.encrypt_stream(pack, passphrase, lambda fh: fh.write(ahead))
            return Written(None)
        have = base() or Listing()
        out = Listing()
        size = 0

        def feed(fh: BinaryIO) -> None:
            nonlocal size
            source = io.BufferedReader(_Rejoined(ahead, stream), crypt.CHUNK)
            with tarfile.open(fileobj=source, mode="r|") as tar:
                for member in tar:
                    tar.members = []  # else it remembers every file
                    pieces = []
                    data = tar.extractfile(member) if member.isreg() else None
                    while data is not None and (piece := data.read(PIECE)):
                        h = hashlib.sha256(piece).hexdigest()
                        if h not in out.where:
                            if known := have.where.get(h):
                                out.where[h] = known
                                out.packs[known[0]] = have.packs[known[0]]
                            else:
                                out.where[h] = (sid, size, len(piece))
                                size += len(piece)
                                fh.write(piece)
                        pieces.append(h)
                    out.files.append(
                        {name: getattr(member, name) for name in _FIELDS}
                        | {
                            "type": member.type.decode("ascii"),
                            "size": member.size if data is not None else 0,
                            "pieces": pieces,
                        }
                    )
            while source.read(crypt.CHUNK):  # the padding after the archive
                pass

        crypt.encrypt_stream(pack, passphrase, feed)
    if size:
        out.packs[sid] = size
    else:
        pack.unlink()
    return Written(out, bool(size))


def _read_up_to(stream: BinaryIO, size: int) -> bytes:
    out = bytearray()
    while len(out) < size and (data := stream.read(size - len(out))):
        out += data
    return bytes(out)


# ---------------------------------------------------------------------- read
def extract(
    listing: Listing, packs: dict[str, Path], passphrase: str, dest: Path, scratch: Path
) -> None:
    """Put the snapshot `listing` describes together in `dest`. Its packs are unpacked
    into `scratch` first; every piece is checked before it is used."""
    for entry in listing.files:
        if sum(listing.where[h][2] for h in entry["pieces"]) != entry["size"]:
            raise SnapshotError(f"the pieces of {entry['name']} are not all of it")
    opened: dict[str, BinaryIO] = {}
    try:
        for pack in listing.packs:
            plain = opened[pack] = (scratch / pack).open("w+b")
            (scratch / pack).unlink()  # only this process has it: nothing stays after a crash

            def copy(fh: BinaryIO, out=plain) -> None:
                while data := fh.read(crypt.CHUNK):
                    out.write(data)

            crypt.decrypt_stream(packs[pack], passphrase, copy)
            if plain.tell() != listing.packs[pack]:
                raise SnapshotError("a pack is not as long as the list says")

        def pieces(entry: dict) -> Iterator[bytes]:
            for h in entry["pieces"]:
                pack, offset, length = listing.where[h]
                if opened[pack].tell() != offset:  # a seek throws away what was read ahead
                    opened[pack].seek(offset)
                data = opened[pack].read(length)
                if len(data) != length or hashlib.sha256(data).hexdigest() != h:
                    raise SnapshotError(f"a piece of {entry['name']} is damaged")
                yield data

        def feed(fh: BinaryIO) -> None:
            def fill(tar: tarfile.TarFile) -> None:
                for entry in listing.files:
                    info = tarfile.TarInfo()
                    for name in _FIELDS:
                        setattr(info, name, entry[name])
                    info.type = entry["type"].encode("ascii")
                    info.size = entry["size"]
                    tar.members = []
                    tar.addfile(info, io.BufferedReader(_Pieces(pieces(entry))))

            crypt.write_tar(fh, fill)

        try:
            with _fed(feed) as stream:
                crypt.read_tar(stream, dest)
                while stream.read(crypt.CHUNK):
                    pass
        except (tarfile.TarError, OSError, ValueError) as exc:
            raise SnapshotError(f"could not unpack the snapshot: {exc}") from exc
    finally:
        for fh in opened.values():
            fh.close()


class _Pieces(io.RawIOBase):
    """A file's pieces as one stream."""

    def __init__(self, source: Iterator[bytes]) -> None:
        self._source, self._now = source, memoryview(b"")

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self._now:
            data = next(self._source, None)
            if data is None:
                return 0
            self._now = memoryview(data)
        n = min(len(buffer), len(self._now))
        buffer[:n] = self._now[:n]
        self._now = self._now[n:]
        return n


def read_listing(path: Path, passphrase: str, sid: str) -> Listing:
    """The list of snapshot `sid`; one of another snapshot under its name is refused."""
    got = bytearray()

    def take(fh: BinaryIO) -> None:
        while data := fh.read(crypt.CHUNK):
            got.extend(data)

    crypt.decrypt_stream(path, passphrase, take)
    try:
        return Listing.from_json(bytes(got), sid)
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise SnapshotError(f"{path.name} is not a list of a snapshot's pieces: {exc}") from exc


def write_listing(path: Path, passphrase: str, listing: Listing, sid: str) -> None:
    data = listing.to_json(sid)
    crypt.encrypt_stream(path, passphrase, lambda fh: fh.write(data))
