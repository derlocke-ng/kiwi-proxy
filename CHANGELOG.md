# Changelog

## Unreleased

- "Send only what changed" says exactly what a device with an older version does: it reports an
  error when a profile or a box starts, and takes no snapshots, until it is updated.
- Turned off again, the folder gets back to what an older version can read. An undo copy could
  prevent that for good.

## 0.35.0

- **Snapshots can send only what changed.** This is new and off; you can wait with it. Turn it on in Preferences, Snapshots, or with
  `kiwi-proxy snapshot set --only-changes on`. A big item, such as a browser profile or a box,
  is then stored in pieces, and a snapshot writes only the pieces that are new. A LibreWolf
  profile of 614 MB sent 586 MB at every close; each device now sends all of it once, then 2 to
  13 MB. Each device builds only on its own pieces, so none can delete what another one needs.
- **Update Kiwi Proxy on every device that shares the folder before you turn it on.** The
  folder becomes format 2 with it. A device with an older version changes nothing in it, but
  does not start its profiles and boxes until it is updated. While it is off nothing changes.
  Snapshots made before stay readable, and it can be turned off again.
- **Devices** on the Snapshots page lists who wrote what is in the folder, and removes a device
  you no longer have. Also `kiwi-proxy snapshot devices` and `forget-device`.
- A folder made by a newer version is named on the Snapshots page, which failed on it before.
- **A copy you gave up is not offered again.** After you took the other device's copy, both
  devices still said that both had changed, and offered the copy you had just replaced. Now
  your choice counts, and the other device learns it with the next snapshot. The replaced copy
  stays in the history.
- Restoring by a short snapshot id that several snapshots share is refused; it took the newest.
- A restored exit's open port waits for your confirmation on every other device, also on one with
  the same name.
- A snapshot folder made by a newer version no longer keeps a profile or a box from starting.
- Choosing a snapshot folder that has not fully arrived yet says so, not "is not empty".
- A snapshot file that was damaged or deleted is noticed: the next snapshot writes its data
  again.
- What a restore cut off by a power failure left unpacked on the disk is deleted at the next
  restore, after a day.

## 0.34.0

- **Snapshots: a stale "in use" mark can be cleared from another device.** A computer that
  crashed left its mark for good. Kiwi Fox and Kiwi Custodia now say how old the mark is and
  offer "Not in use any more". The library has `not_in_use`, `in_use_text` and `age_text`.

## 0.33.4

- Two apps or commands that build the gateway image at the same moment no longer both build it:
  the second waits, then finds it current.
- New screenshots for Kiwi Apps, from the current window.

## 0.33.3

- **A port changed while an exit is up is shown as it is:** the row says which address
  works now and which one after a restart, and Copy copies the one that works now.
  It showed and copied the new one, which nothing answered on yet.

## 0.33.2

- **Ad-blocking off and on again brings back the lists you chose** for new exits, not
  the default ones. While it is off, the page says that new exits block nothing.
- The last DNS service for new exits is greyed out and says that one stays on. It
  switched itself back on without a word.
- The docs no longer link to kiwi-pentesting, which is not public.

## 0.33.1

- Two windows or apps that read the snapshot folder at the same moment no longer make
  one of them miss what is new there.

## 0.33.0

- **Only Tor Browser learns what Tor Browser does.** Every browser and box on a Tor
  exit reached the filtered control port, and with it the sites that were open and
  the keys for onion sites. Tor Browser now signs in as its profile (Kiwi Fox from
  this release on); anyone else gets Tor's status and New Identity only, and a
  profile sees and removes only its own keys. With an older Kiwi Fox, the circuit
  display and onion-site keys wait for its update.
- **A lent port can ask for a password** (`acquire --with-password`), made for the
  session, so other users of the computer cannot use it. Kiwi Hotspot does.
- **A host port never opens with half a login.** On a kiwi-server machine, a user
  without a password was let in with an empty one, and a password without a user
  left the port open. Both are refused, by the module and by the gateway.
- The kiwi-server module runs the gateway image of its own release, not `latest`.
- A blocklist a gateway downloads has a limit of 32 MiB and five minutes, and one
  that was cut off no longer replaces a whole one.
- What servers and containers write is shown without terminal codes, in logs and in
  the command's output.


## 0.32.1

- `kiwi-proxy snapshot list` no longer fails with two or more items of a kind.

## 0.32.0

- **Several newer copies are a question, not the newest one.** When two other devices
  each have a copy of their own, nothing is restored without saying which, and no
  bulk import takes one.
- **A change made while the snapshot folder is away is remembered** (not mounted, not
  synced). It was forgotten, and a restore then kept no copy of it.
- The copy kept before a restore stays for each device, also when another device's
  clock runs ahead.
- A module's first restore that fails leaves nothing behind.
- Files with two names (hard links) are in a snapshot under both.
- An item in the snapshot folder whose name is a path is not read.
- When this device and one other changed, the question names the other device.
- **An interrupted update leaves the program working.** New files are put beside the
  installed ones, tried, and swapped in one step. Before, a full disk or a
  shutdown during an update left a command that did not start.

## 0.31.1

- **Restoring a module's settings can no longer lose a wallet.** A wallet made
  after the snapshot was replaced by the restore without being kept, although
  kiwi-proxy said it was. What is here is now always kept as a snapshot first,
  for exits too; making, renaming or removing an account takes the automatic
  snapshot; and podman failing halfway leaves the settings where they were.
- **A restore no longer deletes the snapshot it needs.** With few snapshots
  to keep, the copy of what was here, or the snapshot being restored, could
  be deleted as the oldest one. Old ones now go once the restore is done, and
  the newest such copy always stays.
- **Kiwi Hotspot can use a VPN exit that has no host port of its own.** The port
  lent to it was never opened on the tunnel. It now is, also after the tunnel was
  started again, and a port is lent only when it answers.

## 0.31.0

- **An exit with ad-blocking off starts.** Its resolver was told to read a
  blocklist that is not there, and exited.

- The gateway's resolver says outright that it uses no plain DNS: it never
  asks the system resolver (`ignore_system_dns`) and doesn't wait for a route
  to a plain DNS server at start (`netprobe_timeout = 0`). Its stamps carry
  their servers' addresses, so it needs no bootstrap lookups either.

- **VPN exits come back by themselves.** A tunnel exit's network namespace now
  belongs to a small holder container; the tunnel (Gluetun) and the gateway
  join it. When the tunnel dies, its firewall rules stay in the namespace (no
  leak), and `heal` (run by the windows) starts a new tunnel into the same
  namespace: the gateway, the browsers and the boxes on it stay and simply
  reconnect. What the dead tunnel left (a WireGuard interface, routing rules and
  tables) is cleared first, never its firewall; a tunnel that does not come back
  leaves the sealed namespace for the next try. Exits started by an earlier version keep their layout (and fail
  closed as before) until they are started again.
- **`kiwi-proxy maintain`**, run by the daily timer: a running tunnel that
  needs a fresh start before it fails gets one, inside its holder (vpn: a
  Riseup certificate within a week of its end is renewed).
- Modules may hand build arguments to their image build (`build_args`).
- **64-bit ARM:** every image is built and tested on ARM in CI as well, and the
  published gateway image (ghcr.io) is multi-arch (amd64 and arm64).

- **New users learn where a free exit comes from:** with no exit yet, `setup`
  and the empty window name the free plugins not installed (`kiwi install
  kiwi-plugin-vpn` for Riseup VPN, `kiwi install kiwi-plugin-tor` for Tor).
  A free offer from a module without a config file (Tor) adds a plain module
  exit.

- **Mullvad is no longer a DNS service.** Mullvad discontinued its public DNS
  on 2 November 2026, and the DNSCrypt list dropped it. New exits ask Quad9,
  Cloudflare and Google. An exit or the preferences that still name Mullvad
  leave it out when read; an exit that asked only Mullvad asks Quad9.
  `--upstream mullvad` says why it is gone.

## 0.30.0

- **A free exit for someone who has none:** `kiwi-proxy setup` offers one when
  an installed module has it (kiwi-plugin-vpn: Riseup VPN), asked at a
  terminal; `setup --add-free` adds it without asking; the empty window shows
  **Add a Free Exit**, with the why behind its (?). Modules say what they
  offer with `free_sources` and `source_help`; `kiwi_proxy.free` adds one.
- **Import…** in the exit dialog shows a module's sources beyond
  NetworkManager (Riseup VPN), each with its (?) where the module has one.

- **A resolver the published list dropped no longer breaks the others.**
  Mullvad's DoH resolver is gone from the DNSCrypt resolver list (December
  2026). `dns sync` and `setup` now cache every stamp the list still has and
  keep the old stamp of one it dropped; they say which. An exit whose
  services include one without a stamp uses the others, and fails only when
  none is left. (The unreleased stamps check from D1 had written nothing at
  all in that case.)

- **The gateway image is published only for a verified release:**
  `images.yml` runs `.github/verify-tag.sh` (signed tag, manifest version,
  the tag's own commit) in a job without package rights; only after it passes
  may the next job push. Run by hand, it rebuilds an already published
  release. Workflow actions are pinned to commit SHAs, the third-party login
  action is gone. `tools/notice-check.sh` checks the notice bar against
  kiwi-template, in CI too.

- **`list` asks podman once**, however many exits (it was two commands per
  exit: 100 for 50 exits). When podman doesn't answer, `list` shows `?` and
  `--json` gives `"running": null`, instead of every exit as down.
- **The window heals one exit at a time**, and while a tunnel stays dead it
  waits longer between tries (8 s, then doubling to 5 minutes) instead of
  trying again every 4 seconds. A poll that ends after the window closed does
  nothing.
- **A consumer's plan is used once more instead of made twice:** `up(reuse=)`
  takes a plan from `plan()` made under a minute ago for the exit as it is
  now, with the same provider container. Kiwi Fox's launch no longer starts
  the provider or checks the upstream a second time.
- The gateway's forwarder gives a client 30 seconds to finish its SOCKS5
  handshake and the upstream as long for its own; once data flows there is
  no limit. Closing a connection waits at most 5 seconds.
- For consumers: `podman.running_names(prefix)` and `podman.container_id(name)`,
  one query each; `gateway.up_ids()`; `pacing.Backoff`.

- **Starting a gateway merges the ad-block lists once, and only when a list
  changed** (it was three times per start). A gateway that is reused rewrites
  none of its DNS files. 220,000 names: one merge in about 70 ms, a reuse in
  under a millisecond.
- **List downloads keep the last good copy:** streamed to a temporary file,
  stopped at 256 MB, one writer per list at a time (timer or by hand), and
  replaced only when complete. Resolver stamps are replaced only when every
  one is in the new list.
- `show` tells a list that isn't downloaded yet from ad-blocking switched off.
- The gateway's forwarder reads an updated list on a thread; connections are
  answered from the old list until the new one is in.

- **Upstream passwords without the command line:** `add`, `set --endpoint` and
  `test` take `--ask-password` (asked, unechoed) or `--password-stdin`. A
  password in the endpoint still works. Two options reading stdin at once are
  refused, and so is a password given two ways. An endpoint that can't be read
  is reported with its password as `***`.
- **An exit is saved with its passwords, or not at all.** `add`, `set`, the
  Edit dialog and a snapshot restore check every field first, then write; if
  the keyring or the disk fails on the way, the exit and its passwords are put
  back as they were (a new exit leaves nothing). A module restore puts its
  folder and secrets back the same way.
- **Private files:** exit records and file-backed secrets are written whole
  (a unique temporary file, then one rename) and readable only by you (0600;
  0700 for folders kiwi-proxy creates). Existing folders keep their mode.
- **A restored host port open to the network waits for a yes** on a device
  other than the one it came from. `show` and the details say so.
- `doctor` says whether the chosen secret store can be used here (a keyring
  needs a session bus), not only which one it is.
- A host port with a user, on an address other machines reach, says that
  SOCKS5 sends that user and password unencrypted.

- **The gateway image is based on Fedora 45.** Fedora 43 reached its end of
  life on 2 December 2026.
- **A gateway running on an older image says so** (`show`, the reuse note of
  `up`, the exit's details): an update rebuilt the image, or brought newer
  sources, while it ran. It is never restarted for it; down and up take the
  new image.
- Unit tests never run podman; see the fix plan's T0.
- **A gateway is used only when it is ready.** The gateway writes how far its
  start got (firewall, listener, DNS) to a file kiwi-proxy reads; a start that
  does not get ready in a minute, or whose resolver does not answer, fails and
  says so, instead of going on with a note. What that start made goes again
  (the gateway, and a provider it started). A gateway already running is
  checked the same way before it is reused; one that is not working is started
  over when nobody is in it. Not being able to tell never tears anything down.
- **One start or stop of an exit at a time**, also across processes: up, down,
  release, reap and heal wait for each other. reap leaves a gateway started in
  the last two minutes alone (a browser may be about to join it), and a VPN
  exit whose host port changed is no longer restarted under its users.
- **Lending a port for a session** (`kiwi-proxy acquire EXIT --for OWNER
  --json`, `relinquish HANDLE`), for Kiwi Hotspot: an exit's SOCKS5 on
  127.0.0.1 without changing the exit. An exit with such a port of its own is
  used as it is; another gets one that is never saved, and only when nobody is
  in its gateway. An open handle holds the gateway; giving the last back stops
  it only if lending started it and nobody else uses it.
- **show and the exit's details say the mode**: sealed, the VPN tunnel's, or
  direct, whose ready line no longer says "sealed". Needs the gateway image
  rebuilt (`kiwi-proxy setup`); older images still count by their log line.
- **An exit record that does not read is said**, by id and field (`list`,
  `doctor`, the window's **Can't Be Read**), instead of left out silently.

## 0.29.0

- **Onion services work again with a country group blocked for every
  relay.** With Preferences → Tor → "Also as entry and middle relays" on, most
  onion services could not be reached: Tor was told to refuse those countries'
  relays for onion services too, and a service picks its own relays. Measured
  with the Fourteen Eyes blocked: 1 of 5 onion services reachable before, 4 of
  5 now. Websites still never go through the blocked countries. Needs
  kiwi-plugin-tor 0.6.0; a Tor exit follows it at its next start.
- **New switch: "Also for onion services"**, under it, off by default
  (`kiwi-proxy prefs --tor-never-strict on`). On brings the old behaviour
  back: no relay in those countries, and most onion services fail.

## 0.28.0

- **A notice under the header when the snapshot folder holds newer copies**
  of exits here: "2 newer snapshots in your folder: shop, work", **Import** and
  ✕. Import restores them; an exit that is up is left alone until it is down,
  and one changed on two devices still asks when it is brought up. ✕ hides the
  notice until another newer snapshot comes. The bar is kiwi-template's kit
  notice (kit 0.1.4), copied until the app moves onto the kit.

## 0.27.2

- **An exit picks its wallet by name**: the exit dialog's **Wallet** row is a
  list of the wallets' names ("The first (Wallet 1)", "Test1") with
  **Manage…** beside it, instead of the node picker with its ids. The exit
  keeps the wallet's id, also when `--opt wallet=` is given a name, so renaming
  a wallet keeps its exits on it. The exit's details and `show` name it.
- **Preferences → Modules lists the modules itself**, each with its state, Set
  up, and Configure… or Wallets…, instead of one row that opened another dialog.

## 0.27.1

- The wallet page works with libadwaita 1.5 (Ubuntu 24.04): its buttons were
  rows of a kind that came in 1.6. 0.27.0's release stopped on this in CI.

## 0.27.0

- **Wallets: a module's accounts.** A module can keep accounts of its own and
  kiwi-proxy shows them: **Wallets…** under Provider modules (instead of
  Configure…) lists them with their state; **New** and **Import** make or take
  one; a wallet's page has its top-up address with a copy button, its history,
  what can be done with it (Register now), Rename, Export… and Remove, and asks
  again every 30 seconds while the wallet waits for a top-up. On the command
  line: `module accounts NAME` and `module account NAME new|show|do|rename|export|rm`.
  An account an exit uses is not removed. kiwi-plugin-myst 0.6.0 uses it for
  Mysterium wallets.
- **A module can name its provider containers** from more than the lease
  (`lease_key`): Mysterium exits on different wallets get nodes of their own.

## 0.26.0

- **Direct exits: no proxy, still sealed.** `kiwi-proxy add NAME direct` (in
  the app, **Direct (no proxy)** under Source) makes an exit whose gateway goes
  out over this machine's own connection, TCP and UDP, with kiwi's resolver
  and blocklists in front. For apps that should not use a proxy but should
  keep their gateway and ad-blocking, such as a plain Kiwi Fox browser or a
  Custodia box. Checked on the VM: it leaves from the VM's own address, refuses
  a blocklisted name, serves its host SOCKS5 port, and a Custodia box on it
  gets TCP and UDP. Needs the gateway image rebuilt once: `kiwi-proxy setup`.

## 0.25.0

- **An exit's details can change an option on the running exit**, for options
  the module marks as changeable (`live_options`): the row has Choose…, and the
  choice is applied at once through the module's `renew`. kiwi-plugin-9proxy
  0.6.1 uses it to put an IP from today's list back on an exit. New IP clears
  that choice first, so it takes a new one.

## 0.24.1

- The picker for an exit option is titled after the option ("City in DE"), not
  "Exit through …".

## 0.24.0

- **An exit option can be picked from a list the module gives** (a `Setting` of
  kind `choice`, with the module's `option_choices`): the row gets a Choose…
  button that opens the picker. kiwi-plugin-9proxy 0.5.0 uses it for the IPs on
  today's list.

## 0.23.0

- **An exit can carry its module's own options.** A module says what else an
  exit can be chosen by (`exit_options`); the exit dialog shows a row for each
  and `add`/`set` take `--opt KEY=VALUE` (`KEY=` clears one). kiwi-plugin-9proxy
  0.4.0 uses it for 9proxy's state, city, zip code and plan. The options are
  stored with the exit only when set and handed to the module's `up` and
  `renew` when those take them.

## 0.22.0

- **Old Kiwi images can be removed.** When Podman's storage is fine, **Check and
  repair** lists Kiwi's own images that nothing uses any more (an image from
  before an app was renamed, a module's adapter the module no longer has) and
  removes them on your word; `kiwi-proxy storage images [--remove]` does the
  same. Images that are not Kiwi's, untagged ones, a box's image and any image
  a container uses stay.

## 0.21.0

- **New exit on 9proxy shows what there is to choose.** No port picker: 9proxy's
  ten ports are handed out by the module. An **Account** row says whether the
  module's account is set and opens its settings (also for Mysterium's
  identity). The Country row no longer says "the module does not say".

## 0.20.0

- **Where an exit is.** The ip-echo answer a measurement already gets carries
  coordinates (ifconfig.co, am.i.mullvad.net, ipinfo.io); they are now kept in
  `exit-coords.json` in the cache folder, beside the exit records rather than in
  them, so an older kiwi-proxy reading a snapshot of a newer record does not
  fail. `endpoint.coords(ip)` for consumers: kiwi-fox 0.12 gives a profile's
  browser its exit's position.

## 0.19.0

- **Preferences behind a gear, a slim menu.** The gear beside the menu opens
  Preferences; the menu keeps only **Take down the exits made here** and **About**.
  Preferences gains **Modules** (the installed provider modules, Manage… for
  their settings) and **Maintenance** (Set up environment, Check environment,
  Check and repair, Tidy up); "Snapshot everything now" is on the Snapshots page.
- The Preferences dialog widens with its pages, so five titles are not cut.

## 0.18.1

- A window callback that returned something true was called again and again by
  GLib (the background worker handed results over with `GLib.idle_add`). Every
  callback now runs once. Found in Kiwi Fox, where the engines page rebuilt
  itself in a loop after an install; Kiwi Proxy's worker had the same flaw.

## 0.18.0

- **A VPN exit whose server stops answering says so**: "VPN not answering" on
  its row and in its details (with a (?)), and in `kiwi-proxy show`. Kiwi Proxy
  asks the tunnel itself every 15 s or so: a TLS handshake with 1.1.1.1 or 9.9.9.9
  from inside the exit's namespace. Nothing else needs doing: measured on the dev
  VM with the server unreachable for three minutes, WireGuard was back 2 s and
  OpenVPN 14 s after it answered again, by themselves, with the exit's members
  kept and nothing leaking. gluetun's own check noticed only after about three
  minutes and stayed "failed" 45 s after traffic flowed, so it is not what the
  app shows. `gateway.tunnel_passes(exit)` for consumers.

## 0.17.0

- **What a module says about an exit's running tunnel is shown**: a row in the
  exit's details with its why behind a (?), a line in `kiwi-proxy show` and in
  `kiwi-proxy up`. kiwi-plugin-vpn 0.7.0 uses it when it fitted a WireGuard
  config's MTU to the path ("MTU 1316, fitted to the path (config 1352)").
  Modules set it as container labels `kiwi-proxy.note` and `kiwi-proxy.note-help`.

## 0.16.0

- **VPN configs that ask for a username and password.** `kiwi-proxy add NAME
  --module vpn --config FILE --login USER` (the password is asked for, or
  `--login-password-stdin`); in the app, VPN username and password rows appear
  under Config when the chosen config asks. Needs kiwi-plugin-vpn 0.6.0.
- The exit dialog names a new exit after a config only once the module takes it.

## 0.15.0

- **A VPN exit from a connection NetworkManager already has.** `kiwi-proxy add
  NAME --module vpn --from "My VPN"`, `kiwi-proxy module sources vpn` to list
  them, and Import… beside Choose… in the exit dialog. Needs kiwi-plugin-vpn
  0.5.0. Checked on the VM: the list, an OpenVPN connection carrying traffic, a
  WireGuard one matching its keyfile, an expired one refused with its date.
- Module hooks `config_sources` and `config_from`, for any module that finds
  configs on the machine.

## 0.14.0

**Several DNS services per exit; the fastest that answers.** An exit's resolver
asked one DNS-over-HTTPS service; when that one did not answer at its start, the
exit had no names for a while. Now an exit asks any of Quad9, Mullvad, Cloudflare
and Google you choose, and dnscrypt-proxy uses the fastest of them that answers
(`lb_strategy = 'first'`); one that is down costs nothing.

- New exits ask all four (Preferences → DNS services). A service chosen there
  before stays the choice; existing exits keep theirs until you edit them.
- The exit dialog: Resolve names through (a resolver in the gateway, or the exit
  itself) and a switch per service. `--upstream quad9,mullvad` on `add`, `set`
  and `prefs`.
- `DnsConfig.upstreams` (the list) and `.services`; `upstream` stays the first,
  for older readers.

## 0.13.0

- **A host SOCKS5 port on a VPN exit.** `--expose` (Offer a SOCKS5 port in the
  app) works on VPN exits too: the port is published on the exit's tunnel, whose
  namespace the gateway shares, and changing it starts the tunnel again. Checked
  on the VM: the VM's own requests through the port leave as the VPN's IP.
  Needs kiwi-plugin-vpn 0.4.0.
- **VPN exits are labelled by their server** (`vpn:94.16.108.143:51820`), not by
  an address on the providers bridge.
- An exit's line says only what its label does not: no VPN exit's own id, no
  9proxy port twice, and the country in capitals (`9proxy:…:60001 (DE)`).

## 0.12.0

**9proxy: one daemon, ten exits, a new IP only when you ask.** Needs
kiwi-plugin-9proxy 0.3.0.

- **A module's container can serve several leases.** `providers.container_of`
  asks the module which container serves a lease (9proxy: one daemon for its ten
  ports) and `providers.lease_alive` whether a lease is served (a port still
  bound to an IP). The gateway's health, repair and logs use them.
- **Leases handed out.** A module with `assign_lease` gives each new exit the
  next free one (9proxy: a port, 60000-60009), and an eleventh is refused.
- **New IP.** `kiwi-proxy renew EXIT`, and New IP in the exit's details, for a
  module that sells IPs (`renew`). The app asks first and says it uses one IP
  from the balance; the exit is measured again when it is up.
- Checked on the VM: Kiwi Fox (Camoufox) on a 0.11 VPN exit loads pages through
  the VPN.

## 0.11.0

**VPN exits: TCP and UDP through your own WireGuard or OpenVPN config.** Needs
kiwi-plugin-vpn 0.3.0. Checked on the VM with real configs (WireGuard, and OpenVPN
over TCP): two VPN exits at once, a Kiwi Custodia box sending TCP and UDP through
its VPN, and nothing getting out with the tunnel down.

- **Tunnel exits.** A module whose manifest says `joins="tunnel"` (a VPN: gluetun,
  one per exit) owns the exit's network namespace: its firewall is the kill switch
  and its route the tunnel. The gateway joins it instead of building its own, its
  forwarder connects targets directly (`KF_UPSTREAM=direct`), and kiwi's DNS and
  blocklists ride the tunnel. `gateway.is_tunnel(exit)` says which exits these are.
  If the tunnel's container ends, the exit is taken down (`heal`) or started over
  (`up`): fail closed.
- **One config per exit.** `kiwi-proxy add NAME --module vpn --config FILE`, and
  New exit → Config: Choose… in the app. The module checks the file (a full
  tunnel, for the internet); it is kept whole as the exit's secret (kind
  `vpnconfig`) and forgotten with the exit.
- A VPN exit resolves names in its gateway and has no host SOCKS5 port yet.
- **Every resolver exit starts sooner.** The gateway's "resolver up" check now asks
  127.0.0.2 itself. It asked the container's own resolver, which the firewall
  blocks, so it waited out its 20 s and a first measurement could find no DNS yet.

## 0.10.1

**Tor Browser's circuit display works.** The gateway puts the exit's token in
front of Tor Browser's per-site SOCKS username, so Tor's events named a username
Tor Browser did not know and the circuit display stayed empty. The control filter
now hands Tor Browser its own username back (long ones folded to a hash too).
Checked on the VM with the real Tor Browser 16.0: the circuit shows three relays
with countries; New circuit for this site and New Identity each change the exit.

- The gateway log notes each New Identity and every command the control filter
  refuses (the command word; for GETINFO/GETCONF the keys, nothing else).

## 0.10.0

**Tor Browser's control port, filtered.** New Identity, the circuit display and
onion-site client keys need Tor's control port; Tor Browser had none (it ran
proxy-only). Needs kiwi-plugin-tor 0.5.0; Kiwi Fox 0.10.3 uses it.

- A Tor exit for Tor Browser (passthrough) gets a Tor of its own with a
  password-protected control port on the providers bridge; the password is the
  exit's, kept like its other secrets.
- The gateway's forwarder filters it on 127.0.0.1:9151 in the exit's namespace,
  the way Whonix's onion-grater does: New Identity (SIGNAL NEWNYM), status and
  circuit reads, the events Tor Browser listens to, and onion-site client keys go
  through; what would change Tor is refused (510) or answered "250 OK" without
  reaching it (taking ownership, DisableNetwork=0); the password and Tor's
  configuration stay out of reach. The gateway's firewall permits that one port.
- **The gateway image is rebuilt when kiwi-proxy is newer** than the image, at the
  next start, as module images are since 0.9.2; a failed rebuild stops the start.

## 0.9.3

- **The Eyes group for every relay, if you want it:** Preferences → Tor → "Also as
  entry and middle relays" (`kiwi-proxy prefs --tor-never-all on`). Off, the group's
  countries are never the exit (as before); on, never any relay of a circuit. The
  (?) says what it costs: fewer guards to choose from.
- **Tor's monitor, nyx,** for a Tor exit that is up: "Tor monitor (nyx)" in its
  menu opens it in a terminal, `kiwi-proxy nyx EXIT` in this one. Needs
  kiwi-plugin-tor 0.4.1.

## 0.9.2

- **A module's image is rebuilt when the module is newer.** Updating a module
  left its image as it was until `kiwi-proxy module setup` ran, so a Tor image
  from before kiwi-plugin-tor 0.4 would have ignored an exit's Only and Never
  lists and exited anywhere. Images now carry a hash of what they are built from;
  the first start after an update rebuilds a stale one (about 30 seconds for Tor,
  once), and a rebuild that fails stops the start instead of using the old image.

## 0.9.1

- **0.9.0 shipped without two files** (the "?" help and the DNS page) and with
  three others as they were in 0.8.2, so its window and `kiwi-proxy prefs` failed
  to start. 0.9.1 is 0.9.0 as it was meant to be. Update if you have 0.9.0.

## 0.9.0

**Where a Tor exit may leave.** Needs kiwi-plugin-tor 0.4.0 for the lists; with an
older Tor module an exit keeps its one country.

- **Only and Never, per exit.** The exit editor's "Exits through" opens the
  exit's own country list (Only and Never on every row, never both) and its relay
  list (the running exit relays from the Tor Project's directory, fastest first,
  searchable by name, network or fingerprint). A country set to Never takes its
  relays out of the list at once, and the line at the bottom says what Tor will
  do. On the command line: `--country de,se,ch --never hu,tr --node FINGERPRINT`,
  and `kiwi-proxy module nodes tor` lists the relays.
- **Preferences → Tor:** one choice of four, no group or the Five, Nine or
  Fourteen Eyes, blocked for every Tor exit; their countries are not offered in
  the lists at all. Each choice says how many exits it leaves.
  `kiwi-proxy prefs --tor-never nine`.
- **Each selection runs its own Tor.** Two Tor exits with different countries
  shared one Tor process before, and with it the first one's country. A Tor
  container is now keyed by what its exits ask for.
- An exit made with `--country` before keeps that one country; an exit without
  lists is written exactly as before, so an older kiwi-proxy still reads it.
- `kiwi-proxy prefs` shows and sets what new exits start with and the Eyes group.

## 0.8.3

- **Preferences → DNS:** what a new exit starts with, its resolver and whether it
  blocks ads and trackers; each exit is still changed in its own editor. Used by the
  app, `kiwi-proxy add` and exits other apps make.
- **Short texts, the rest behind a (?).** Rows and groups say what they are in a
  few words; a small (?) opens the explanation and a link to the app's page on
  kiwi-network.eu. The helper is shared with Kiwi Fox and Kiwi Custodia.
- The list of exits is wider (up to 920 px), like the other two apps.

## 0.8.2

- **A dead proxy fails at once.** Bringing up an exit whose proxy did not answer
  took 37 to 52 seconds (measured on the dev VM): 15 for the pre-flight's connect,
  about 21 for the gateway's resolver waiting on an upstream that never answers,
  and 5 for each of three echo services. Before a gateway is started its proxy is
  now asked for a SOCKS5 greeting: a refused port fails in under a second, no
  answer in five, and the error says which ("refuses connections", "does not
  answer", "is not a SOCKS5 proxy"). Provider exits (Tor, Mysterium) are not
  affected.
- **Check and repair** in the menu, and `kiwi-proxy storage check|repair`:
  podman's quick storage check (`podman system check --quick`, 0.07 s; the full
  one takes 13 s and reported 1142 mtime-only changes on healthy images), with
  every broken container named and whose it is. Repair removes Kiwi's broken
  containers, others only when asked (`--theirs-too`), then lets podman repair
  what is left. The dialog is shared with Kiwi Fox and Kiwi Custodia.
- **Repair on start:** the window removes kiwi-proxy's own containers a crash or
  a reset left ("created", "exited", "dead"); `kiwi-proxy storage leftovers
  --remove` by hand. One made in the last two minutes is left alone, since
  another app may be starting it.

## 0.8.1

- **Snapshot everything now, in the app.** `kiwi-proxy snapshot now` had no
  counterpart in the window: there was only Snapshots… per exit. The main menu has
  "Snapshot everything now", and the Snapshots preferences page a row with the same
  button; both take every exit and every module's settings and say what they took.
  The page's row is shared, so Kiwi Fox and Kiwi Custodia offer the same for theirs.

## 0.8.0

**Snapshots: your exits on your other devices.** One folder, chosen once per
device, holds encrypted snapshots; your sync client (Nextcloud) carries it to your
other devices, and Kiwi Fox and Kiwi Custodia will use the same folder.

- **What travels:** each exit with both of its passwords, and each provider
  module's settings with its podman secrets (for Mysterium the keystore, the
  identity and its passphrase; the node's database stays).
- **When:** automatically after you add or change an exit or configure a module,
  and whenever you ask. Five are kept per item, ten at most.
- **Encrypted** with gpg (AES-256, the passphrase stretched to gpg's maximum).
  The passphrase is entered once per device and kept in its GNOME keyring. Nothing
  in the folder names what it holds: no exit names, no device names, no times.
  A snapshot opens by hand with gpg, zstd and tar.
- **Which copy is newer** is decided by lineage, not clocks. An exit the folder
  holds a newer copy of says so in its row, and bringing it up asks first: restore
  and bring up, or bring up as it is. When both devices changed it, you choose.
  A restore keeps what was here as a snapshot first, so it can be undone.
- **In the app:** Preferences (Ctrl+,) with the Snapshots page; Snapshots… in an
  exit's menu (history, Snapshot now, Restore); a group "In your snapshot folder,
  not on this device"; a banner when snapshots are locked; "Use a snapshot folder"
  on a device with no exits yet.
- **On the command line:** `kiwi-proxy snapshot setup | status | unlock | lock | set
  | list | now | history | restore | forget`. `up` warns when the folder holds a
  newer copy. See docs/snapshots.md.
- Provider modules may name what a snapshot leaves out (`snapshot_exclude`).
- Snapshots need `gpg` and `zstd`; everything else works without them.

## 0.7.3

- **A bigger window, and the size you leave it at.** The window opened at
  760×620, smaller than its own dialogs (the node picker is 720×780), so those
  came up squeezed. It now opens at 1040×840, and the size and maximized state
  it has when closed are kept in `config/window.json` for the next start.

## 0.7.2

- **The picker shows the id you clicked.** Choosing a module's exit — a Mysterium
  node — showed short ids in the list and offered a field "Or an id to force"
  that had nothing to do with the list. Clicking a row now puts its full id into
  that field, where it can be read and copied (a copy button sits beside it);
  typing there forces an id the list does not show, as before. The field says
  what it wants, by example: "Node id, 0xcbb6…eb78 for example".
- **Modules name their leases.** A provider may set `lease_noun` ("node",
  "server", "port"); the picker, the editor's row (titled *Node* instead of
  *Exit*, with the full id and a copy button), the details dialog ("mysterium ·
  node 0x… · country de", copyable) and `module leases` use it. A module that
  does not say still has "exits".
- The modules dialog offers to copy a configured identity (0x…) when the module
  reports one.

## 0.7.1

- **A member that must keep its contents is kept.** Taking an exit down — the
  stop button in Kiwi Proxy, `kiwi-proxy down`, a replace, `reap` — removes every
  container joined to its gateway, and a Kiwi Custodia box is one: whatever was
  installed in it went with the exit. A member now labels itself
  `kiwi-proxy.snapshot=<image>` and kiwi-proxy commits it to that image before
  removing it; when the commit fails the member is left in place. `kiwi-proxy
  down` and the confirmation in Kiwi Proxy say which members are kept.
- **A failed `podman ps` is not "nobody is inside".** `reap` and `release` tear a
  gateway down when no running member is left, and a listing that failed (podman
  under load times out) looked like that. It is an error now — in the window too,
  which used to take the exit down unasked when it could not list the members.

## 0.7.0

- **An exit is IPv4 to the world.** A CONNECT by name used to be handed to the
  upstream to resolve, and a SOCKS upstream with IPv6 (Mullvad's) picked an AAAA
  record now and then — so `kiwi-proxy check`, a `curl` through the host port and
  the probes showed the exit's IPv6, while a member that resolved through the
  gateway's resolver (which answers no AAAA) connected by IPv4. Two addresses for
  one exit is a tell. In resolver mode the forwarder now resolves names itself,
  through that resolver, and connects the upstream by IPv4; a name with no A
  record is refused (host unreachable). Remote-DNS exits (Tor) pass names through
  as before. The pre-flight measurement from this machine (`up`, `test`) asks by
  IPv4 as well, so the exit it reports is the one members get. `kiwi-proxy setup`
  rebuilds the gateway image.

## 0.6.1

- **Check the exit works on an exit that is down**: the gateway is brought up for
  the measurement and taken down again (`kiwi-proxy check NAME` too), so an exit
  need not be running to learn where it leaves. kiwi-fox shows that record.
- **A provider that died is started again behind its gateway.** A tunnel node
  whose session ended fails closed and exits (kiwi-plugin-myst 0.5.1);
  `gateway.heal()` — run by the app's poll and by `kiwi-proxy reap` — starts a
  fresh node and adapter on the same pinned address, and the gateway, its members
  and their route stay. Tunnel containers get no podman restart policy any more:
  a restarted tunnel lost its adapter to the old namespace and answered nothing.
- A module exit whose provider container has gone says so in its row ("provider
  gone — see its logs") and from `check`, instead of a bare SOCKS code; and the
  probe's SOCKS refusals are spelled out ("network unreachable at the exit — a
  tunnel exit whose tunnel is down fails closed").

## 0.6.0

Seeing and choosing a module's exit, and resolving names, made plainer.

- **Container logs.** The exit details has a **View logs** button, and the CLI
  `kiwi-proxy logs NAME` (and `module logs NAME`), showing the provider's own log
  — did Mysterium connect, what error is it stuck on — and the gateway's, for any
  module (tor, vpn, 9proxy, mysterium). A module that declares its `log_marker`
  gets its own lines quoted in a start-up error, not the daemon's debug noise.
- **One "Resolve through" choice** replaces the DNS mode plus a separate upstream:
  the exit itself (.onion, the exit's own resolver), or a named resolver run in the
  gateway — Quad9, Cloudflare, Mullvad, Google. Ad-blocking applies either way, as
  before.
- **The country field can be searched** (it is a real search-as-you-type list now),
  and the provider picker copies the selected id and resolves a typed short id
  (`0xcbb6…eb78`), prefix or any unique piece to the full one, so an exit is easy to
  pin or change by id.
- **One module sets up at a time** — two image builds at once made podman serialise
  and look hung — and a build says plainly when the module still needs configuring
  (Mysterium with no identity yet).

## 0.5.0

Choosing a module's exit the way Mysterium's own app does.

- **A picker for a module's exit.** The exit editor's Exit row opens a dialog
  that lists every exit the module offers for the country — a Mysterium provider,
  a gluetun server — best first, with short ids ("0xcbb6…eb78"), place, IP type,
  quality and ISP; a search box that takes any part of an id, a city or an ISP;
  one toggle per IP type (residential, hosting, cellular, …); and a field to
  force an id the list does not show. The exit of an existing module exit is
  changed the same way (`kiwi-proxy set NAME --lease ID` on the CLI; `up
  --replace` applies it to a running gateway).
- A lease carries `kind` (the IP type), `quality` and `isp` where the module
  knows them, and `module leases NAME --country DE --kind residential --search
  cbb6` filters like the picker. kiwi-plugin-myst 0.4.0 fills them in and
  offers every provider instead of the best sixty — which were all hosting.

## 0.4.0

What a module needs from you, asked in one place.

- **Module settings.** A module declares what it needs before it can run —
  a file, a password, a text — and the app's Provider modules dialog gets a
  **Configure…** button for it: a file chooser, an unechoed password field.
  The CLI has `module settings NAME` and `module config NAME KEY=VALUE …
  --ask KEY`; `module status` and `module list` say when a module is not
  configured. (kiwi-plugin-myst 0.3.0 uses it for the identity keystore and
  its passphrase.)
- **Every country, by name.** The exit editor's country field is a searchable
  list — "DE — Germany (361)" — filled by the module with where it can actually
  exit and how many exits it has there (kiwi-plugin-tor 0.3.0: Tor's running
  exit relays from the Tor directory; kiwi-plugin-myst 0.3.0: discovery's
  provider counts). A module that cannot say gets every country there is.
  `kiwi-proxy module countries NAME` prints the same list.
- **Leases by country.** `module leases NAME --country DE`, and the exit editor
  asks the module again as the country changes — Mysterium has hundreds of
  providers per country. Modules that cannot filter are called as before.
- The editor loads a module's leases off the main thread, and keeps the choice
  made so far while it does.
- **Tunnel modules work under SELinux.** A container given `/dev/net/tun` runs
  with `--security-opt label=disable`: Fedora's `container_t` may not open the
  device, so every tunnel (gluetun, the Mysterium node) failed with "failed to
  create TUN device: permission denied". Caps, `no-new-privileges` and the user
  namespace are unchanged.
- A provider container that fails to start is removed again, and the error
  quotes its last log lines — stdout and stderr, colours stripped. `kiwi-proxy
  down` of an exit whose gateway never came up still lets its provider go.
- Measuring an exit asks ipinfo.io and then am.i.mullvad.net when ifconfig.co
  refuses (a hosting exit gets an empty 429 there), and a refusal is reported
  with its HTTP status instead of "unparseable data ''".
- `--country` takes only a real two-letter code, lowercased; a word is refused
  with a pointer to `module countries`.

## 0.3.1

The app has its icon back, and is called Kiwi Proxy.

- **GNOME could not match the window to its entry.** The window's app-id was
  `dev.kiwinetwork.KiwiProxy` while the desktop entry was `kiwi-proxy.desktop`
  with `StartupWMClass=kiwi-proxy`, so the shell showed a blank icon and no name.
  The id is `eu.kiwinetwork.KiwiProxy` now, like the other kiwi apps, and the
  entry and the icon are named after it; the install writes the launcher's
  absolute path into `Exec`, and removes the old file names.
- The app is **Kiwi Proxy** in the grid, the window title and About — the command
  keeps its dash, the app does not.
- `show`, the app's details and the editor no longer say ad-blocking is off in
  remote DNS mode: since 0.3.0 the lists apply in both modes, and the editor
  offers them in both; only the resolver's upstream is resolver-only.

## 0.3.0

Exits are the proxies other apps share.

- **Ad-blocking in remote DNS mode too.** The forwarder gets the exit's blocklist
  whatever the DNS mode, so a browser in remote mode — Tor Browser, anything
  that hands the proxy its names — has listed names refused as well. Only the
  resolver and its config stay out of a remote exit; `--no-blocklist` still
  turns filtering off. A running remote exit picks this up when it is next
  brought up.
- **Tor exits are passthrough by default.** An exit on an isolation provider
  (the tor module) is created with `socks_auth=passthrough`: a member without
  SOCKS credentials still gets the exit's token, Tor Browser keeps a circuit
  per site, so one exit serves every kind of member and nothing has to be
  switched later. `--socks-auth inject` keeps the old behaviour; existing
  exits are left as they are.
- Docs: a consumer — kiwi-fox 0.4, kiwi-pentesting, kiwi-custodia — references
  an exit the user defined; several profiles or tools share the exit's one
  gateway and each lets go with `release(ignore=…)`. `docs/consumers.md` says
  how, and no longer tells a consumer to register an exit per profile.

## 0.2.1

No gateway could start. Fixed.

- **The forwarder crashed at start in every gateway without a host listener**,
  which is every kiwi-fox profile and every plain `kiwi-proxy up`. With
  `KF_EXPOSE_CREDS_FILE` unset it read the empty path as the current directory
  and died with `IsADirectoryError` before listening; the gateway then exited
  and every bring-up failed with "gateway exited during start". An empty path
  now means no credentials. Two tests start the forwarder exactly as a gateway
  does, with and without the host listener; the one test of its entry point had
  only ever set the listener up.

## 0.2.0

- **Ad-blocking everywhere a name is seen**: the forwarder refuses blocked names
  for socks5h clients on the host port, not only the in-gateway resolver; each set
  of lists gets its own merged file (one shared file let exits overwrite each
  other's lists); `dns update` refreshes every list an exit uses; kiwi-server
  gateways fetch their lists through their own exit (`adblock`, `blocklist_urls`);
  `--no-blocklist`.
- **The app** (`kiwi-proxy-gui`, GTK 4 + libadwaita): exits with their state, bring
  up/take down, add/edit (endpoint or provider module, host port and password, DNS,
  Tor Browser passthrough), details with the gateway's members, copy the host
  proxy address, provider modules and their images, setup. Choose blocklists per
  exit, test an upstream before saving, duplicate an exit.
- Ships its own icon from kiwi-icons (`svg/classic/kiwi-proxy.svg`).

## 0.1.0

The proxy engine kiwi-fox carried, split out into its own app.

- **From kiwi-fox, unchanged in behaviour**: the gateway image (nftables
  default-drop with one permitted destination, the credential forwarder including
  Tor Browser passthrough, dnscrypt-proxy through the exit), endpoint parsing and
  pre-flight, DNS stamps and blocklists, the provider plugin contract and loader,
  the `kf-providers` bridge with static provider addresses, reconcile.
- **Exits**: named upstreams any app can create (`kiwi-proxy add/list/show/set/rm`),
  passwords in the Secret Service or 0600 files.
- **Headless gateways**: `kiwi-proxy up` brings an exit up with no browser and keeps
  it up; `down`, `name`, `check`, `ps`, `reap`. A gateway is shared: a second
  consumer gets the running one, and it goes when its last member leaves.
- **Host listener**: `--expose [ADDR:]PORT` publishes an exit's SOCKS5 on the host,
  optionally password-protected; `kiwi-proxy@NAME.service` keeps one up at login.
- **kiwi-server module** (`server-module/kiwi-proxy`): exits for the mesh on a node
  or the master; the gateway image is published to GHCR for it.
- Consumer API for kiwi-fox and kiwi-pentesting (`docs/consumers.md`).
