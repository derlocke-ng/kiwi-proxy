"""Credentials: entered without the command line seeing them, never in errors,
and saved all or nothing — a failed write leaves the exit and its passwords as
they were. Private records are written whole, 0600, beside where they go."""

from __future__ import annotations

import io
import json
import stat

import pytest

from kiwi_proxy import cli, endpoint, exits, paths, secrets

MARK = "synthetic-secret-7f3a"


def _stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


# ------------------------------------------------------------- entering
def test_add_reads_the_upstream_password_from_stdin(monkeypatch, capsys):
    _stdin(monkeypatch, MARK + "\n")
    assert cli.main(["add", "w", "socks5://u@10.64.0.1:1080", "--password-stdin"]) == 0
    ex = exits.find_by_name("w")
    assert secrets.lookup(ex.id) == MARK and ex.endpoint.has_password
    assert MARK not in capsys.readouterr().out


def test_add_asks_for_the_password_unechoed(monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": MARK)
    assert cli.main(["add", "w", "socks5://u@10.64.0.1:1080", "--ask-password"]) == 0
    assert secrets.lookup(exits.find_by_name("w").id) == MARK


def test_a_password_given_two_ways_is_refused(monkeypatch, capsys):
    _stdin(monkeypatch, "other\n")
    rc = cli.main(["add", "w", f"socks5://u:{MARK}@10.64.0.1:1080", "--password-stdin"])
    assert rc == 1 and "one way" in capsys.readouterr().err
    assert exits.find_by_name("w") is None


def test_two_things_reading_stdin_are_refused(monkeypatch, capsys):
    _stdin(monkeypatch, "a\nb\n")
    rc = cli.main([
        "add", "w", "socks5://u@10.64.0.1:1080", "--password-stdin",
        "--expose", "127.0.0.1:1081", "--expose-user", "x", "--expose-password-stdin",
    ])  # fmt: skip
    assert rc == 1 and "only one" in capsys.readouterr().err
    assert exits.find_by_name("w") is None


def test_an_inline_password_still_works(capsys):
    assert cli.main(["add", "w", f"socks5://u:{MARK}@10.64.0.1:1080"]) == 0
    assert secrets.lookup(exits.find_by_name("w").id) == MARK


@pytest.mark.parametrize(
    "spec",
    [
        f"socks5://u:{MARK}@",
        f"ftp://u:{MARK}@h:1",
        f"h:x:u:{MARK}",
        f"socks5://u:{MARK}@h:notaport",
    ],
)
def test_an_endpoint_that_does_not_parse_never_shows_its_password(spec, capsys):
    with pytest.raises(endpoint.EndpointError) as err:
        endpoint.parse(spec)
    assert MARK not in str(err.value)
    assert cli.main(["add", "w", spec]) != 0
    out, errs = capsys.readouterr()
    assert MARK not in out + errs


# ------------------------------------------------------------ all or nothing
class FlakyStore:
    """secrets.store that fails on the n-th call."""

    def __init__(self, monkeypatch, fail_at):
        self.n, self.fail_at, self.real = 0, fail_at, secrets.store
        monkeypatch.setattr(secrets, "store", self)

    def __call__(self, *a, **k):
        self.n += 1
        if self.n == self.fail_at:
            raise OSError("the keyring is locked (fake)")
        return self.real(*a, **k)


def test_a_keyring_that_fails_on_add_leaves_no_exit(monkeypatch):
    FlakyStore(monkeypatch, fail_at=2)  # the endpoint password goes in, the host one fails
    _stdin(monkeypatch, "host-pw\n")
    rc = cli.main([
        "add", "w", f"socks5://u:{MARK}@10.64.0.1:1080",
        "--expose", "127.0.0.1:1081", "--expose-user", "x", "--expose-password-stdin",
    ])  # fmt: skip
    assert rc == 1
    assert exits.find_by_name("w") is None
    assert not list(paths.secrets_dir().glob("*")) if paths.secrets_dir().exists() else True


def test_a_bad_last_option_on_set_changes_nothing(capsys):
    cli.main(["add", "w", "socks5://u:old-pw@10.64.0.1:1080"])
    ex = exits.find_by_name("w")
    before = (paths.exit_dir(ex.id) / "exit.json").read_text()
    rc = cli.main(
        ["set", "w", "--endpoint", f"socks5://u:{MARK}@10.64.0.9:1080", "--blocklist", "nope"]
    )
    assert rc == 1
    assert (paths.exit_dir(ex.id) / "exit.json").read_text() == before
    assert secrets.lookup(ex.id) == "old-pw", "the password the exit had stays"


def test_a_keyring_that_fails_on_set_keeps_the_old_password_and_record(monkeypatch):
    cli.main(["add", "w", "socks5://u:old-pw@10.64.0.1:1080"])
    ex = exits.find_by_name("w")
    before = (paths.exit_dir(ex.id) / "exit.json").read_text()

    def broken_save(e):
        raise OSError("disk full (fake)")

    monkeypatch.setattr(exits, "save", broken_save)
    with pytest.raises(OSError):
        cli.main(["set", "w", "--endpoint", f"socks5://u:{MARK}@10.64.0.9:1080"])
    assert secrets.lookup(ex.id) == "old-pw", "rolled back"
    assert (paths.exit_dir(ex.id) / "exit.json").read_text() == before


def test_a_password_change_on_a_running_exit_says_it_applies_at_the_next_start(monkeypatch, capsys):
    from kiwi_proxy import gateway

    cli.main(["add", "w", "socks5://u:old-pw@10.64.0.1:1080"])
    monkeypatch.setattr(gateway, "is_up", lambda i: True)
    _stdin(monkeypatch, MARK + "\n")
    assert (
        cli.main(["set", "w", "--endpoint", "socks5://u@10.64.0.1:1080", "--password-stdin"]) == 0
    )
    out = capsys.readouterr().out
    assert "up --replace" in out and MARK not in out


# ------------------------------------------------------------- private files
def test_exit_records_and_file_secrets_are_private_and_whole(monkeypatch):
    monkeypatch.setenv("KIWI_PROXY_SECRETS", "file")
    cli.main(["add", "w", f"socks5://u:{MARK}@10.64.0.1:1080"])
    ex = exits.find_by_name("w")
    rec = paths.exit_dir(ex.id) / "exit.json"
    assert stat.S_IMODE(rec.stat().st_mode) == 0o600
    sec = paths.secrets_dir() / f"{ex.id}.endpoint"
    assert stat.S_IMODE(sec.stat().st_mode) == 0o600
    assert MARK not in rec.read_text() and json.loads(rec.read_text())["name"] == "w"
    assert not list(rec.parent.glob("*.tmp")) and not list(sec.parent.glob("*.tmp*"))


def test_doctor_says_the_backend_and_whether_it_can_be_used(monkeypatch, capsys, empty_podman):
    monkeypatch.setenv("KIWI_PROXY_SECRETS", "keyring")
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    cli.main(["doctor"])
    out = capsys.readouterr().out
    assert "keyring" in out and "not usable" in out and "KIWI_PROXY_SECRETS=file" in out
