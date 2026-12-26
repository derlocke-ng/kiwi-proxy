"""Snapshots: encrypted copies of what the kiwi apps hold, in one folder that syncs.

One folder, chosen once per device, is shared by Kiwi Proxy (exits, module
settings), Kiwi Fox (profiles) and Kiwi Custodia (boxes). The apps never sync
anything themselves: the user adds the folder to a sync client (Nextcloud) and the
apps only ever write finished, encrypted, never-changing files into it (see
``folder``). This module is the part every app shares: settings, the passphrase,
taking and restoring a snapshot, and how this device's copy of an item relates to
the folder's.

**Which copy is newer** is decided by lineage, never by clocks: every snapshot
names its parent (the snapshot the device's copy came from) and that one's
ancestors, and every device remembers, per item, the snapshot its copy came from
(its *base*) and whether it changed since. Two machines' clocks never matter.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import io
import json
import shutil
import socket
import tarfile
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, Field

from .. import __version__, paths
from . import crypt, keyring
from .errors import BadPassphrase, Locked, NotReady, NotSetUp, SnapshotError
from .folder import ANCESTORS, Device, Folder, Meta, valid_item
from .folder import heads as _line_heads

__all__ = [
    "BadPassphrase",
    "Device",
    "Folder",
    "Locked",
    "Meta",
    "NotReady",
    "NotSetUp",
    "Relation",
    "Settings",
    "SnapshotError",
]

KINDS = ("exit", "module", "profile", "box")
MIN_PASSPHRASE = 12
MAX_KEEP = 10
SETTINGS_FILE = "snapshots.json"

# A passphrase entered in this process when the keyring could not keep it.
_session: dict[str, str] = {}


# ------------------------------------------------------------------- settings
class Settings(BaseModel):
    """This device's snapshot settings, one file for all three apps."""

    folder: str
    device_name: str
    device_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    keep: int = Field(5, ge=1, le=MAX_KEEP)
    automatic: bool = True
    ask_older: bool = True


def settings_path() -> Path:
    return paths.config_dir() / SETTINGS_FILE


def load_settings() -> Settings | None:
    path = settings_path()
    if not path.is_file():
        return None
    try:
        return Settings.model_validate_json(path.read_text())
    except ValueError:
        return None


def save_settings(s: Settings) -> None:
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(s.model_dump_json(indent=2) + "\n")
    tmp.replace(path)


def missing_tools() -> list[str]:
    return crypt.missing_tools()


# ---------------------------------------------------------------- the folder
def setup(
    folder: Path, passphrase: str, *, device_name: str | None = None, remember: bool = True
) -> tuple[Settings, bool]:
    """Use `folder` on this device: join it when it is a snapshot folder already
    (the passphrase must fit), make it one otherwise. Returns (settings, created)."""
    if missing := missing_tools():
        raise SnapshotError(f"snapshots need {' and '.join(missing)}, which this machine lacks")
    folder = folder.expanduser().absolute()
    existing = Folder.at(folder)
    if existing is not None:
        existing.unlock(passphrase)
        opened, created = existing, False
    else:
        if len(passphrase) < MIN_PASSPHRASE:
            raise SnapshotError(f"choose a passphrase of at least {MIN_PASSPHRASE} characters")
        opened, created = Folder.create(folder, passphrase), True
    old = load_settings()
    s = Settings(
        folder=str(folder),
        device_name=device_name or (old.device_name if old else socket.gethostname()),
        device_id=old.device_id if old else str(uuid.uuid4()),
        keep=old.keep if old else 5,
        automatic=old.automatic if old else True,
        ask_older=old.ask_older if old else True,
    )
    save_settings(s)
    _remember(opened.id, passphrase, remember)
    return s, created


def _remember(folder_id: str, passphrase: str, remember: bool) -> None:
    _session[folder_id] = passphrase
    if remember:
        keyring.store(folder_id, passphrase, label=f"Kiwi snapshots ({folder_id[:8]})")


def _settings() -> Settings:
    s = load_settings()
    if s is None:
        raise NotSetUp("no snapshot folder is set up on this device")
    return s


def folder(passphrase: str | None = None) -> Folder:
    """This device's snapshot folder, unlocked. Raises NotSetUp, Locked, or
    SnapshotError when the folder is not there."""
    s = _settings()
    opened = Folder.at(Path(s.folder))
    if opened is None:
        raise SnapshotError(f"{s.folder} is not there, or not synced yet")
    given = passphrase or _session.get(opened.id)
    kept = None if given else keyring.lookup(opened.id)
    secret = given or kept
    if not secret:
        raise Locked("snapshots are locked on this device; unlock them with the passphrase")
    try:
        opened.unlock(secret)
    except BadPassphrase as exc:
        if kept:
            raise Locked(
                "the passphrase kept on this device no longer opens the folder; unlock again"
            ) from exc
        raise
    if kept:
        # Asked once per process: a window polls, and a keyring that happens to be
        # locked must not prompt every few seconds.
        _session[opened.id] = kept
    return opened


def unlock(passphrase: str, *, remember: bool = True) -> Folder:
    opened = folder(passphrase)
    _remember(opened.id, passphrase, remember)
    return opened


def _look(s: Settings | None) -> tuple[Folder | None, str]:
    """This device's folder without unlocking it, and what is wrong with it: one made by a
    newer version is a thing to say, not to fail on."""
    if s is None:
        return None, ""
    try:
        return Folder.at(Path(s.folder)), ""
    except SnapshotError as exc:
        return None, str(exc)


def lock() -> None:
    """Forget the passphrase on this device (keyring and this process)."""
    opened, _problem = _look(load_settings())
    folder_id = opened.id if opened else None
    if folder_id:
        keyring.clear(folder_id)
        _session.pop(folder_id, None)
        Folder.forget_unlocked(folder_id)


def unlocked() -> bool:
    """Set up and the passphrase at hand, without checking it against the folder."""
    opened, _problem = _look(load_settings())
    return bool(opened and (_session.get(opened.id) or keyring.lookup(opened.id)))


@dataclass
class Status:
    settings: Settings | None
    folder_present: bool
    unlocked: bool
    missing_tools: list[str]
    in_pieces: bool = False  # the folder's snapshots send only what changed
    problem: str = ""  # why a folder that is there cannot be used
    has_pieces: bool = False  # or may have, also when it is off again


def status() -> Status:
    s = load_settings()
    found, problem = _look(s)
    return Status(
        s,
        found is not None,
        unlocked() if found else False,
        missing_tools(),
        found is not None and found.in_pieces,
        problem,
        found is not None and found.format >= 2,
    )


def set_pieces(on: bool) -> None:
    """Whether new snapshots in the folder send only what changed: for every device that
    shares it, so all of them need kiwi-proxy 0.35 before it is turned on."""
    folder().set_pieces(on)


# --------------------------------------------------------------- devices
def devices() -> list[Device]:
    """Every device that wrote what is in the folder, this one included."""
    return folder().devices()


def forget_device(device_id: str) -> list[Meta]:
    """Delete the snapshots of a device that is gone for good. What nobody else has a newer
    copy of stays, and is returned: restore it here first, then it can go too."""
    if device_id == _settings().device_id:
        raise SnapshotError("that is this device")
    opened = folder()
    mine = next((d for d in opened.devices() if d.id == device_id), None)
    if mine is None:
        raise SnapshotError("no such device wrote anything in the folder")
    stay: list[Meta] = []
    for kind, item in sorted(mine.items):
        with _item_lock(kind, item):
            stay += opened.forget_device(kind, item, device_id)
    with contextlib.suppress(SnapshotError, OSError):
        opened._settle()
    return stay


# ---------------------------------------------------------- per-item state
@dataclass
class ItemState:
    """This device's copy of an item: the snapshot it came from, and whether it
    changed since."""

    base: str | None = None
    ancestors: list[str] = field(default_factory=list)
    changed: bool = False


def check_item(item: str) -> str:
    """The item's id, when it is one: a uuid or a module's name. It names files and
    folders on this device and can come from a snapshot somebody else wrote."""
    if not valid_item(item):
        raise SnapshotError(f"{item!r} is not the name of anything a snapshot can hold")
    return item


def _state_file(folder_id: str, kind: str, item: str) -> Path:
    return paths.data_dir() / "snapshot-state" / folder_id / kind / f"{item}.json"


def _load_state(folder_id: str, kind: str, item: str) -> ItemState:
    try:
        d = json.loads(_state_file(folder_id, kind, item).read_text())
        return ItemState(d.get("base"), list(d.get("ancestors") or []), bool(d.get("changed")))
    except (OSError, ValueError):
        return ItemState()


def _save_state(folder_id: str, kind: str, item: str, st: ItemState) -> None:
    path = _state_file(folder_id, kind, item)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"base": st.base, "ancestors": st.ancestors, "changed": st.changed}))
    tmp.replace(path)


_held = threading.local()  # the items this thread has locked


@contextlib.contextmanager
def _item_lock(kind: str, item: str) -> Iterator[None]:
    """One snapshot or restore of an item at a time, across the three apps. A
    restore holds it while it keeps the current copy, which is a snapshot too: the
    thread that has it may take it again."""
    held = _held.__dict__.setdefault("items", set())
    if (kind, item) in held:
        yield
        return
    directory = paths.runtime_dir() / "snapshot-locks"
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"{kind}-{item}.lock").open("w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        held.add((kind, item))
        try:
            yield
        finally:
            held.discard((kind, item))
            fcntl.flock(fh, fcntl.LOCK_UN)


def base_of(kind: str, item: str, folder_id: str) -> str | None:
    """The snapshot this device's copy of an item came from, if any."""
    return _load_state(folder_id, kind, item).base


def mark_changed(kind: str, item: str) -> None:
    """This device's copy changed (a profile ran, a box was used). No-op when
    snapshots are not set up.

    The folder need not be there (not mounted, not synced yet) or readable (made by a
    newer version; this must never keep a profile or a box from starting): which folder
    it will be is not known then, so the change is noted for every folder this device's copy
    was ever compared with. Forgetting it would call the copy unchanged later, and a
    restore would keep nothing of it."""
    s = load_settings()
    if s is None:
        return
    check_item(item)
    opened, _problem = _look(s)
    if opened is not None:
        folders = [opened.id]
    else:
        root = paths.data_dir() / "snapshot-state"
        folders = [p.parent.parent.name for p in root.glob(f"*/{kind}/{item}.json")]
    for folder_id in folders:
        st = _load_state(folder_id, kind, item)
        if not st.changed:
            st.changed = True
            _save_state(folder_id, kind, item, st)


def forget_local(kind: str, item: str) -> None:
    """The item is gone from this device: forget what its copy came from."""
    opened, _problem = _look(load_settings())
    if opened is not None:
        _state_file(opened.id, kind, item).unlink(missing_ok=True)


# ------------------------------------------------------------------ take
def add_bytes(tar: tarfile.TarFile, name: str, data: bytes, *, mode: int = 0o600) -> None:
    """Put `data` into the archive as the file `name`."""
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = int(dt.datetime.now(dt.UTC).timestamp())
    tar.addfile(info, io.BytesIO(data))


def take(
    kind: str,
    item: str,
    name: str,
    fill: Callable[[tarfile.TarFile], None],
    *,
    extra: dict | None = None,
    aside: bool = False,
    supersede: list[Meta] | None = None,
    app: str = "kiwi-proxy",
    version: str = __version__,
) -> Meta:
    """Snapshot this device's copy of an item into the folder, then prune the
    item to the number to keep. `aside` keeps it without making it the copy's new
    base (the copy is about to be replaced by a restore), and prunes nothing: the
    restore does that when it is done. `supersede` lists
    snapshots from other devices this copy wins over (the user chose it). `fill` may be
    called twice: when a file of the snapshot is deleted while it is written."""
    if kind not in KINDS:
        raise SnapshotError(f"unknown kind {kind!r}")
    check_item(item)
    s = _settings()
    opened = folder()
    with _item_lock(kind, item):
        if opened.in_pieces and opened.is_somebody_else(kind, item, s.device_id):
            opened.forget_own()
            s = s.model_copy(update={"device_id": str(uuid.uuid4())})
            save_settings(s)
        st = _load_state(opened.id, kind, item)
        line = [st.base, *st.ancestors] if st.base else []
        # "Keep this device's": the snapshots it wins over become its ancestors, so
        # the other devices see a newer copy instead of two lines.
        for other in supersede or ():
            line += [other.id, *other.ancestors]
        here = {m.id for m in opened.metas(kind, item)}
        ancestors = sorted(dict.fromkeys(a for a in line if a), key=lambda a: a not in here)
        ancestors = ancestors[:ANCESTORS]
        meta = opened.write(
            kind=kind,
            item=item,
            name=name,
            device=s.device_name,
            device_id=s.device_id,
            parent=st.base,
            ancestors=ancestors,
            app=app,
            version=version,
            fill=fill,
            extra=extra,
            aside=aside,
        )
        if not aside:
            _save_state(opened.id, kind, item, ItemState(meta.id, ancestors, False))
            opened.prune(kind, item, s.keep)
    return meta


def auto(
    kind: str,
    item: str,
    name: str,
    fill: Callable[[tarfile.TarFile], None],
    *,
    extra: dict | None = None,
    app: str = "kiwi-proxy",
    version: str = __version__,
) -> str | None:
    """An automatic snapshot: nothing when snapshots are not set up or switched
    off; otherwise taken, and a line to show when that was not possible. Without
    one, the copy is noted as changed since its last snapshot. Never raises — it
    rides along with something else the user did."""
    s = load_settings()
    if s is None:
        return None
    with contextlib.suppress(SnapshotError, OSError):
        mark_changed(kind, item)  # a snapshot that is taken clears it
    if not s.automatic:
        return None
    try:
        take(kind, item, name, fill, extra=extra, app=app, version=version)
    except Locked:
        return "no snapshot taken: snapshots are locked on this device"
    except (SnapshotError, OSError) as exc:
        return f"no snapshot taken: {exc}"
    return None


# --------------------------------------------------------------- reading
def find(metas: list[Meta], sid: str) -> Meta:
    """The snapshot whose id is `sid` or begins with it; refused when several do."""
    found = [m for m in metas if m.id == sid] or [m for m in metas if sid and m.id.startswith(sid)]
    if not found:
        raise SnapshotError(f"no snapshot {sid} of this item in the folder")
    if len(found) > 1:
        raise SnapshotError(f"{len(found)} snapshots begin with {sid}: give more of the id")
    return found[0]


def history(kind: str, item: str) -> list[Meta]:
    return folder().metas(kind, item)


def catalog(kinds: tuple[str, ...] = KINDS) -> dict[tuple[str, str], list[Meta]]:
    """Every item in the folder of the given kinds, with its snapshots newest
    first."""
    out: dict[tuple[str, str], list[Meta]] = {}
    for meta in folder().metas():
        if meta.kind in kinds:
            out.setdefault((meta.kind, meta.item), []).append(meta)
    return out


@dataclass
class Relation:
    """How this device's copy of an item relates to the folder's snapshots.

    state:
      none          no snapshot, and not on this device
      only_here     on this device, never snapshotted
      not_here      snapshots exist, the item is not on this device
      same          this device's copy is the newest snapshot
      changed_here  this device's copy is newer (changed since its snapshot)
      folder_newer  the folder holds a newer snapshot than this device's copy
      diverged      both changed since they parted, or several devices have a newer
                    copy of their own (`heads`); someone has to choose
    """

    state: str
    head: Meta | None = None
    heads: list[Meta] = field(default_factory=list)
    # The newest copies this device does not have: what a restore could take.
    choices: list[Meta] = field(default_factory=list)

    @property
    def newer_elsewhere(self) -> bool:
        return self.state in ("folder_newer", "diverged")

    @property
    def several(self) -> bool:
        """More than one copy from elsewhere that the others do not know: there is no
        newest one to take, so nothing is restored without saying which."""
        return len(self.choices) > 1

    def devices(self) -> str:
        """Who has the copies to choose from: "titan, today 14:05; desk, …"."""
        return "; ".join(f"{m.device}, {when_text(m.created)}" for m in self.choices)

    def pick(self) -> Meta:
        """The snapshot to restore when none was named. Refused when it would be a
        choice between devices."""
        if self.head is None:
            raise SnapshotError("no snapshot in the folder")
        if self.several:
            raise SnapshotError(
                f"there are {len(self.choices)} copies that differ ({self.devices()}): "
                "look at the history and name the one to restore"
            )
        return self.head

    def describe(self) -> str:
        h = self.head
        if self.several and self.state == "diverged":
            return f"{len(self.choices)} copies that differ: " + ", ".join(
                dict.fromkeys(m.device for m in self.choices)
            )
        when = f"{h.device}, {when_text(h.created)}" if h else ""
        return {
            "none": "no snapshot",
            "only_here": "no snapshot yet",
            "not_here": f"not on this device · newest from {when}",
            "same": f"snapshot {when_text(h.created)}" if h else "snapshot taken",
            "changed_here": "changed since its last snapshot",
            "folder_newer": f"newer snapshot from {when}",
            "diverged": f"changed here and on {h.device}" if h else "changed on two devices",
        }[self.state]


def relation(
    kind: str,
    item: str,
    *,
    here: bool,
    metas: list[Meta] | None = None,
    folder_id: str | None = None,
) -> Relation:
    """Compare this device's copy with the folder. `metas` (newest first) and
    `folder_id` save a folder read when the caller has them."""
    if metas is None or folder_id is None:
        opened = folder()
        metas, folder_id = opened.metas(kind, item), opened.id
    heads = _line_heads(metas)
    head = heads[0] if heads else (metas[0] if metas else None)
    if not metas:
        return Relation("only_here" if here else "none")
    if not here:
        return Relation("not_here", head, heads, heads)
    st = _load_state(folder_id, kind, item)
    if st.base is None:
        return Relation("diverged", head, heads, heads)  # a copy of unknown origin
    # A line this copy won over is answered, though no snapshot says so yet.
    open_ = [h for h in heads if h.id not in st.ancestors]
    if open_:
        heads, head = open_, open_[0]
    if len(heads) > 1:
        # Also when all of them came from the copy here: that does not say which.
        others = [h for h in heads if h.id != st.base]
        return Relation("diverged", others[0], heads, others)
    assert head is not None
    if head.id == st.base:
        # A file of it is gone (deleted, or by another device that did not know of it):
        # this device still has the copy, so the next snapshot is due.
        return Relation("changed_here" if st.changed or _lost(head) else "same", head, heads)
    if st.base in head.ancestors:
        return Relation("diverged" if st.changed else "folder_newer", head, heads)
    if head.id in st.ancestors:
        return Relation("changed_here", head, heads)  # ours is newer, the folder lost it
    return Relation("diverged", head, heads)


def _lost(head: Meta) -> bool:
    if head.pieces is None:
        return False
    try:
        return not folder().ready(head)
    except SnapshotError:
        return False


# --------------------------------------------------------------- restore
def restore(
    kind: str,
    item: str,
    sid: str,
    apply: Callable[[Path, Meta], None],
    *,
    here: bool,
    keep_current: Callable[[], object] | None = None,
    keep_always: bool = False,
    staging_root: Path | None = None,
) -> Meta:
    """Restore one snapshot: unpack it into a staging folder, hand that to `apply`
    (which moves it into place), and record it as this device's base.

    When the device has a copy with unsnapshotted changes, `keep_current` is called
    first; it takes a snapshot *aside*, so the restore can be undone. `keep_always`
    calls it even when no change was noted: for small items whose changes can come
    from places that do not note them (a module's own files).

    The snapshot is unpacked before anything else, and old ones are pruned only once
    the restore is done: never the one restored, nor the copy just kept."""
    check_item(item)
    s = _settings()
    opened = folder()
    metas = opened.metas(kind, item)
    meta = find(metas, sid)
    if not opened.ready(meta):
        raise NotReady(
            f"the snapshot of {meta.name} from {meta.device} has not fully arrived yet; "
            "wait for the sync to finish"
        )
    root = staging_root or paths.data_dir()
    root.mkdir(parents=True, exist_ok=True)
    with _item_lock(kind, item):
        _clear_stale(root)
        staging = Path(tempfile.mkdtemp(prefix=".restore-", dir=root))
        given_up = _load_state(opened.id, kind, item).base if here else None
        protect = [meta.id]
        try:
            opened.extract(meta, staging)
            if here and keep_current is not None:
                st = _load_state(opened.id, kind, item)
                if keep_always or st.changed or st.base is None or st.base != meta.id:
                    kept = keep_current()
                    if isinstance(kept, Meta):
                        protect.append(kept.id)
            apply(staging, meta)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        _save_state(
            opened.id, kind, item, ItemState(meta.id, _after_choosing(meta, metas, given_up), False)
        )
        with contextlib.suppress(SnapshotError, OSError):
            opened.prune(kind, item, s.keep, protect=tuple(protect))
    return meta


def _after_choosing(meta: Meta, metas: list[Meta], given_up: str | None) -> list[str]:
    """The ancestors of a copy just restored. This device's own line (`given_up`: the
    snapshot its copy came from), which the user replaced, counts as past from now on: else
    it would be offered again as if it were new, here and on every other device. Another
    device's line that was not taken stays a question."""
    past = [
        h for h in _line_heads(metas) if h.id == given_up != meta.id and meta.id not in h.ancestors
    ]
    line = [*(h.id for h in past), *meta.ancestors, *(a for h in past for a in h.ancestors)]
    return [a for a in dict.fromkeys(line) if a != meta.id][:ANCESTORS]


def _clear_stale(root: Path) -> None:
    """What a restore cut off by a power failure left unpacked, unencrypted, a day ago or
    longer: no restore takes that long."""
    for pattern in (".restore-*", ".packs-*"):
        for left in root.glob(pattern):
            with contextlib.suppress(OSError):
                if time.time() - left.stat().st_mtime > 86400:
                    shutil.rmtree(left, ignore_errors=True)


def forget(kind: str, item: str) -> int:
    """Delete every snapshot of an item from the folder."""
    opened = folder()
    removed = opened.forget(kind, item)
    _state_file(opened.id, kind, item).unlink(missing_ok=True)
    return removed


# ---------------------------------------------------------------- in use
def mark_in_use(kind: str, item: str) -> None:
    s = _settings()
    folder().mark_in_use(kind, item, s.device_id, s.device_name)


def clear_in_use(kind: str, item: str) -> None:
    s = _settings()
    folder().clear_in_use(kind, item, s.device_id)


def in_use_elsewhere(kind: str, item: str) -> list[tuple[str, dt.datetime]]:
    s = _settings()
    return folder().in_use_elsewhere(kind, item, s.device_id)


def not_in_use(kind: str, item: str, seen: list[tuple[str, dt.datetime]]) -> None:
    """The user says the other devices in `seen` (from `in_use_elsewhere`) do not use
    the item any more: one that crashed leaves its mark for good."""
    s = _settings()
    folder().drop_in_use(kind, item, s.device_id, seen)


# ---------------------------------------------------------------- wording
def when_text(moment: dt.datetime, now: dt.datetime | None = None) -> str:
    """ "today 14:05", "yesterday 22:10", "8 November 18:40", in local time."""
    local = moment.astimezone()
    today = (now or dt.datetime.now().astimezone()).date()
    clock = local.strftime("%H:%M")
    if local.date() == today:
        return f"today {clock}"
    if local.date() == today - dt.timedelta(days=1):
        return f"yesterday {clock}"
    day = f"{local.day} {local.strftime('%B')}"
    if local.year != today.year:
        day += f" {local.year}"
    return f"{day} {clock}"


def age_text(moment: dt.datetime, now: dt.datetime | None = None) -> str:
    """How long ago, roughly: "5 minutes", "3 hours", "60 days"."""
    seconds = ((now or dt.datetime.now(dt.UTC)) - moment).total_seconds()
    minutes = max(1, int(seconds // 60))  # another device's clock may be ahead
    if minutes >= 48 * 60:
        count, unit = minutes // (24 * 60), "day"
    elif minutes >= 60:
        count, unit = minutes // 60, "hour"
    else:
        count, unit = minutes, "minute"
    return f"{count} {unit}{'s' if count != 1 else ''}"


def in_use_text(marks: list[tuple[str, dt.datetime]], now: dt.datetime | None = None) -> str:
    """ "lime for 60 days (since 27 October 18:40)", for every mark."""
    return " and ".join(
        f"{device} for {age_text(since, now)} (since {when_text(since)})" for device, since in marks
    )


def size_text(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size // 1024} kB"
    return f"{size / (1024 * 1024):.1f} MB".replace(".0 MB", " MB")
