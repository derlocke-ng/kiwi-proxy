# Snapshots

A snapshot is an encrypted copy of an exit, or of a provider module's settings,
in one folder that your sync client (for example Nextcloud) carries to your
other devices. With snapshots you set up an exit once and use it on every
device, passwords included. Kiwi Fox (profiles) and Kiwi Custodia (boxes) use
the same folder and the same passphrase through kiwi-proxy's snapshot library.

The apps never sync anything themselves. They write finished, encrypted files into
the folder and read them back; moving the folder between devices is the sync
client's job. Use the apps on one device at a time: a snapshot carries a copy from
one device to the next, it does not merge two copies that were used at once.

## Set up

On the first device:

```bash
kiwi-proxy snapshot setup ~/Nextcloud/kiwi-snapshots
```

Choose a passphrase of at least 12 characters. It is kept in this device's
keyring (see [Encryption](#encryption) for a machine without one) and never in
the folder. **It cannot be recovered**: without it nothing in the folder
can be read. Then add the folder to your sync client, and take the first
snapshots:

```bash
kiwi-proxy snapshot now
```

On every other device, once the folder has arrived there:

```bash
kiwi-proxy snapshot setup ~/Nextcloud/kiwi-snapshots
kiwi-proxy snapshot list
kiwi-proxy snapshot restore mullvad-se
```

The same is in the app: Preferences (Ctrl+,) → Snapshots → Folder → Choose…. On a
device with no exits yet, "Use a snapshot folder" sits under "Add an exit".

## What is in a snapshot

| Item | What travels | Left out |
| --- | --- | --- |
| Exit | its `exit.json` and every secret kept for it: the upstream's password, the host port's password, a VPN exit's config file, a Tor Browser exit's control port password | nothing |
| Module settings | the module's state folder, its podman secrets | what the module calls rebuildable (`snapshot_exclude`) |

A module's settings are, for Mysterium, the keystore, the identity and the
keystore's passphrase; the node's database is left out.

## When snapshots are taken

- After you add or change an exit (window or CLI), and after you configure a
  module, when "Snapshot automatically" is on (the default).
- Whenever you press "Snapshot now" (an exit's menu → Snapshots…) or run
  `kiwi-proxy snapshot now`.

Five are kept per item, ten at most (`kiwi-proxy snapshot set --keep N`). The
newest copy kept before a restore always stays, even beyond that number. The
oldest goes when a new one is made; the newest of each line never does.

## Which copy is newer

Decided by lineage, never by clocks. Every snapshot names the snapshot the device's
copy came from; every device remembers which snapshot its copy came from and
whether it changed since. So a device can tell:

| State | Meaning |
| --- | --- |
| up to date | this device's copy is the newest snapshot |
| changed since its last snapshot | this device's copy is newer |
| newer snapshot from quince | another device made a newer one from this copy |
| changed here and on quince | both changed since they parted; you choose |
| not on this device | only in the folder; Restore brings it here |

When the folder holds newer copies of exits here, a notice under the window's
header says so ("2 newer snapshots in your folder: shop, work") with
**Import**, which restores them. An exit that is up is left alone until you
bring it down, and one that changed here and elsewhere is not imported: that
is the question below. ✕ hides the notice until another newer snapshot comes.

Bringing an exit up when the folder holds a newer copy asks first ("Ask before
using an older copy", on by default): restore and bring up, or bring up as it is.
When both changed, you choose: use the snapshot, or keep this device's copy (it
then becomes the newest, for every device). When several other devices each have a
newer copy of their own, none is the newest: pick one in the item's snapshots
(`snapshot history NAME`, then `snapshot restore NAME --id ID`), or keep this
device's.

**A restore can be undone.** What this device has is snapshotted first ("kept
before a restore" in the history), and that one can be restored like any other.

A restore is refused while the exit is up (take it down first), and when another
exit on this device already has the same name. A restore happens completely or
not at all: if the keyring refuses a password, the exit stays as it was.

**A host port open to the network waits for a yes.** An exit whose host port
other machines can reach without a password is restored on another device with
that port off. `show` and the exit's details say so; switch it on with
`kiwi-proxy set NAME --expose ADDR:PORT --expose-open`, or with **Open to other
machines** in **Edit…**. On the device the snapshot came from, it is restored
as it was.

## The folder

```
kiwi-snapshots/
  folder.json                   {"format": 1, "kind": "kiwi-snapshots", "id": …}
  check.gpg                     proves a passphrase is the right one
  items/<key>/<id>.meta.gpg     what the snapshot is: name, device, time, lineage
  items/<key>/<id>.snap.gpg     the data
  items/<key>/<id>.pack.gpg     with "Send only what changed": the pieces that are new
  items/<key>/<id>.list.gpg     and the snapshot's files, with where their pieces lie
  items/<key>/inuse-<device>.gpg   "in use on lime" (profiles and boxes)
```

An `inuse-` file goes when that device closes the item. After a crash it stays until the
device uses the item again, or until you say **Not in use any more** on another one.

- Nothing in a name says what it is, except the random id of a device in `inuse-`. `<key>` is derived from the item under a
  secret that only `check.gpg` holds; `<id>` is random. Kinds, names, devices and
  times are inside the encrypted files.
- Every file is written under a `.part` name and renamed when complete (Nextcloud
  ignores `*.part`), the data before its meta. Files are never changed afterwards:
  new snapshots are new files, old ones are deleted. A sync client has nothing to
  merge and nothing to make conflict copies of; a conflict copy it makes anyway is
  ignored.
- A snapshot whose data has not fully arrived yet shows as "still arriving" and
  cannot be restored until it has.

## Send only what changed

**This is new in Kiwi Proxy 0.35.0, and off until you turn it on.** You can wait with it.

By default every snapshot is the whole item, packed. For a big profile or box you can have
only the changes sent: **Send only what changed** in Preferences, **Snapshots**, or

```bash
kiwi-proxy snapshot set --only-changes on     # off goes back
```

**Update Kiwi Proxy to 0.35.0 or later on every device that shares the folder first.** The
setting is kept in the folder, so it holds for all of them. A
device with an older version changes nothing in the folder and takes no snapshots until you
update it. Kiwi Fox and Kiwi Custodia report an error there when you start a profile or a box
("made by a newer version"), although it does start. If you take a newer copy after the
update, what you did there in the meantime is kept as a snapshot first.

- The files of an item bigger than 4 MB are cut into pieces of 64 kB. A snapshot writes the
  pieces that this device's earlier snapshots of the item do not have, and a list of all its
  files. **The first one of each device is as big as before.** A browser profile of 614 MB
  then took 2 to 13 MB for each snapshot after that.
- Each device builds only on what it wrote itself, and deletes only that. So nothing a
  device still needs can be deleted by another one, however long it was offline. The folder
  holds the full data once for each device that uses the item.
- The data of an older snapshot stays while a newer one needs it. When most of it is no
  longer used, or after 100 snapshots in a row, a full copy is written again.
- "Keep per item" counts for each device by itself: nobody else deletes its snapshots in
  pieces.
- A file that is damaged or gone is never built on: the next snapshot writes its pieces
  again. Snapshots that share a damaged file cannot be restored, and say so.
- When you turn it off, new snapshots are whole again. An older Kiwi Proxy can use the folder
  again once no snapshot in pieces is left: after each device has taken as many new ones of
  each item as you keep, and at least three. Remove devices you no longer have.
- Snapshots made before stay readable either way.

### A device you no longer have

What a device wrote stays until that device deletes it, or until you remove the device:
**Devices** on the Snapshots page of Preferences, or

```bash
kiwi-proxy snapshot devices                 # who wrote how much, and when last
kiwi-proxy snapshot forget-device laptop --yes
```

- The newest copy of anything stays, and the command names it. Restore that item on a device
  you still have, use it once, and then remove the old device again.
- If the device was not gone after all, its profiles and boxes are untouched: it finds its data
  missing in the folder and sends all of it once more. Snapshots it made meanwhile without a
  connection may be incomplete until then.
- Remove a device when the sync is up to date. While a newer copy has not fully arrived, its
  snapshots of that item stay.
- **A computer you installed again is a new device**, also when it has the same name. The old
  one stays in the list with its last date until you remove it.
- If two computers run with one identity, for example after you cloned a disk, the second one
  to notice becomes a device of its own, by itself. It notices once the folder is synced: let
  both sync before you go on working on them.

## Encryption

gpg, symmetric, AES-256, the passphrase stretched with gpg's strongest setting
(iterated and salted SHA-512 at the maximum count). Each gpg call gets a private,
empty home directory that is removed afterwards: your own `~/.gnupg` is never
touched, and no gpg-agent keeps the passphrase. The passphrase reaches gpg through
a pipe, never on a command line or in the environment.

You can open a snapshot without any kiwi app:

```bash
gpg -d FILE.snap.gpg | zstd -d | tar -x
```

(`kiwi-proxy snapshot history NAME` says which file is which; the meta files are
JSON, `gpg -d FILE.meta.gpg`.)

When there is a `.list.gpg` instead, the snapshot is in pieces. Decrypt the list, and
every `.pack.gpg` in the same folder, into one place (`gpg -d ID.pack.gpg | zstd -d >
ID.pack`, the same for `ID.list`). This script then makes a tar archive of it:

```python
# open-pieces.py: python3 open-pieces.py ID out.tar
import hashlib, io, json, sys, tarfile

doc = json.load(open(sys.argv[1] + ".list"))
def piece(n):
    sha256, pack, offset, length = doc["pieces"][n]
    with open(doc["packs"][pack][0] + ".pack", "rb") as f:
        f.seek(offset)
        data = f.read(length)
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit(f"{f.name} is damaged, or not the right one")
    return data
with tarfile.open(sys.argv[2], "w") as tar:
    for file in doc["files"]:
        info = tarfile.TarInfo(file["name"])
        info.type, info.linkname = file["type"].encode(), file["linkname"]
        info.mode, info.mtime, info.size = file["mode"], file["mtime"], file["size"]
        tar.addfile(info, io.BytesIO(b"".join(map(piece, file["pieces"]))))
```

On a machine without a Secret Service (a server over SSH) the passphrase is kept
the way kiwi-proxy keeps every other password there: a 0600 file under
`~/.config/kiwi-proxy/secrets`. `kiwi-proxy snapshot lock` forgets it on this
device; `unlock` asks again.

## Commands

```
kiwi-proxy snapshot setup FOLDER [--device NAME]   make or join the folder
kiwi-proxy snapshot status                         folder, device, locked or not
kiwi-proxy snapshot unlock | lock                  enter or forget the passphrase here
kiwi-proxy snapshot set [--keep N] [--automatic on|off] [--ask-older on|off] [--device NAME]
kiwi-proxy snapshot list                           everything in the folder, and its state here
kiwi-proxy snapshot now [EXIT | module:NAME ...]   snapshot now (default: all)
kiwi-proxy snapshot history EXIT | module:NAME     the snapshots of one item
kiwi-proxy snapshot restore EXIT | module:NAME [--id ID] [--yes]
kiwi-proxy snapshot forget EXIT | module:NAME --yes   delete its snapshots from the folder
```

`--passphrase-stdin` reads the passphrase from standard input (scripts);
`--no-remember` uses it for this command only.

## For the other apps

`kiwi_proxy.snapshots` is the library: `take(kind, item, name, fill)`,
`relation(kind, item, here=…)`, `restore(kind, item, id, apply, here=…,
keep_current=…, keep_always=…)`, `mark_changed`, `mark_in_use` / `in_use_elsewhere` / `not_in_use`, and the
screens in `kiwi_proxy.ui.snapshots` (the Snapshots preferences page, the unlock
prompt, the history dialog, the "newer copy" prompt). The kinds are `exit`,
`module`, `profile` and `box`.
