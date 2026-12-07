"""WarmPool bookkeeping with a fake sandbox (no Docker; the real containers are in test_docker_sandbox.py)."""

from __future__ import annotations

import time

from agentguard_web.sandbox import WarmPool


class FakeProc:
    def __init__(self) -> None:
        self.code: int | None = None

    def poll(self) -> int | None:
        return self.code


class FakeWarm:
    def __init__(self, n: int) -> None:
        self.n = n
        self.proc = FakeProc()
        self.removed = False

    def remove(self) -> None:
        self.removed = True


class FakeSandbox:
    def __init__(self) -> None:
        self.started: list[FakeWarm] = []
        self.fail = False

    def start_warm(self) -> FakeWarm | None:
        if self.fail:
            raise OSError("docker is not available")
        w = FakeWarm(len(self.started))
        self.started.append(w)
        return w


def _settle(pool: WarmPool, ready: int) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with pool._lock:
            if len(pool._ready) == ready and pool._starting == 0:
                return
        time.sleep(0.01)
    raise AssertionError(f"pool did not settle at {ready} ready containers")


def test_fill_keeps_size_ready_and_take_refills():
    sb = FakeSandbox()
    pool = WarmPool(sb, 2)
    pool.fill()
    _settle(pool, 2)
    first = pool.take()
    assert first is sb.started[0]
    _settle(pool, 2)                       # one started to replace it
    assert len(sb.started) == 3
    assert not first.removed               # the job removes it when done


def test_a_container_that_exited_while_waiting_is_never_used():
    sb = FakeSandbox()
    pool = WarmPool(sb, 1)
    pool.fill()
    _settle(pool, 1)
    dead = sb.started[0]
    dead.proc.code = 2
    got = pool.take()
    assert got is not dead and dead.removed
    _settle(pool, 1)                       # either way, one is ready for the next job


def test_size_zero_starts_nothing():
    sb = FakeSandbox()
    pool = WarmPool(sb, 0)
    pool.fill()
    assert pool.take() is None and sb.started == []


def test_close_removes_every_waiting_container_and_stops_refilling():
    sb = FakeSandbox()
    pool = WarmPool(sb, 3)
    pool.fill()
    _settle(pool, 3)
    pool.close()
    assert all(w.removed for w in sb.started)
    assert pool.take() is None
    time.sleep(0.05)
    assert len(sb.started) == 3


def test_a_failing_start_leaves_the_job_to_start_its_own():
    sb = FakeSandbox()
    sb.fail = True
    pool = WarmPool(sb, 1)
    pool.fill()
    _settle(pool, 0)
    assert pool.take() is None
