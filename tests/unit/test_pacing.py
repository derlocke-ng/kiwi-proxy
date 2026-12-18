from kiwi_proxy.pacing import Backoff


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def test_one_run_at_a_time_and_pauses_that_grow():
    c = Clock()
    b = Backoff(first=8, cap=60, clock=c)
    assert b.start() and not b.start(), "one at a time"
    b.finished()
    assert not b.start(), "pause after a run"
    c.t += 8
    assert b.start()
    b.finished()
    c.t += 8
    assert not b.start(), "the pause doubled"
    c.t += 8
    assert b.start()
    for _ in range(10):
        b.finished()
        c.t += 60
        assert b.start()
    assert b.delay == 60, "capped"


def test_settling_resets_the_pause():
    c = Clock()
    b = Backoff(first=8, clock=c)
    for _ in range(4):
        b.start()
        b.finished()
        c.t += b.delay
    b.settle()
    assert b.delay == 0 and b.start()


def test_settle_with_a_pause_for_callers_that_look_by_running():
    c = Clock()
    b = Backoff(clock=c)
    b.settle(pause=20)
    assert not b.start()
    c.t += 20
    assert b.start()


def test_no_idle_retry_loop():
    """A heal that never fixes anything, looked at every 4 s for an hour: a few
    dozen runs, not 900."""
    c = Clock()
    b = Backoff(first=8, cap=300, clock=c)
    runs = 0
    for _ in range(900):
        if b.start():
            runs += 1
            b.finished()
        c.t += 4
    assert runs < 25
