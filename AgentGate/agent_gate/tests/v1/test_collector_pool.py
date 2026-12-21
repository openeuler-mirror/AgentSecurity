import asyncio
import threading

import pytest

from agent_gate.shared.collector import _CollectorPool


@pytest.fixture
def pool():
    pool = _CollectorPool(1)
    try:
        yield pool
    finally:
        pool._executor.shutdown(wait=True)


async def test_pool_wakes_one_waiter_in_queue_order_per_release(pool, monkeypatch):
    loop = asyncio.get_running_loop()
    started = [asyncio.Event() for _ in range(4)]
    release = [threading.Event() for _ in started]
    order = []
    wakes = []
    wake = pool._wake

    def record_wake(ready, kind):
        wakes.append(ready)
        wake(ready, kind)

    def collect(index):
        order.append(index)
        loop.call_soon_threadsafe(started[index].set)
        assert release[index].wait(2)
        return {"index": index}

    monkeypatch.setattr(pool, "_wake", record_wake)
    tasks = [asyncio.create_task(pool.run(lambda: collect(0)))]
    try:
        await asyncio.wait_for(started[0].wait(), timeout=1)
        tasks.extend(asyncio.create_task(pool.run(lambda idx=idx: collect(idx))) for idx in range(1, 4))
        await asyncio.sleep(0)

        for index in range(1, 4):
            release[index - 1].set()
            await asyncio.wait_for(started[index].wait(), timeout=1)
            assert order == list(range(index + 1))
            assert len(wakes) == index

        release[-1].set()
        assert await asyncio.gather(*tasks) == [{"index": index} for index in range(4)]
    finally:
        for event in release:
            event.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.parametrize("cancel_before_wake", [True, False], ids=["before-result", "after-result"])
async def test_pool_passes_slot_forward_when_selected_waiter_is_cancelled(pool, monkeypatch, cancel_before_wake):
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    collected = []
    wake = pool._wake
    selected = False

    def hold_slot():
        loop.call_soon_threadsafe(started.set)
        assert release.wait(2)
        return {}

    def collect(index):
        collected.append(index)
        return {"index": index}

    def cancel_first_grant(ready, kind):
        nonlocal selected
        if not selected:
            selected = True
            if cancel_before_wake:
                tasks[2].cancel()
            wake(ready, kind)
            if not cancel_before_wake:
                tasks[2].cancel()
        else:
            wake(ready, kind)

    monkeypatch.setattr(pool, "_wake", cancel_first_grant)
    tasks = [asyncio.create_task(pool.run(hold_slot))]
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        tasks.extend(asyncio.create_task(pool.run(lambda idx=idx: collect(idx))) for idx in range(1, 4))
        await asyncio.sleep(0)

        tasks[1].cancel()
        with pytest.raises(asyncio.CancelledError):
            await tasks[1]

        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(tasks[2], timeout=1)
        assert selected
        assert await asyncio.wait_for(tasks[3], timeout=1) == {"index": 3}
        assert collected == [3]
    finally:
        release.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_pool_skips_kind_at_limit_when_handing_off_free_slot(monkeypatch):
    pool = _CollectorPool(2)
    wakes = []
    wake = pool._wake

    def record_wake(ready, kind):
        wakes.append(kind)
        wake(ready, kind)

    monkeypatch.setattr(pool, "_wake", record_wake)
    loop = asyncio.get_running_loop()
    kinds = ("user_info", "system_info")
    started = [asyncio.Event() for _ in kinds]
    release = [threading.Event() for _ in kinds]

    def hold(index):
        loop.call_soon_threadsafe(started[index].set)
        assert release[index].wait(2)
        return {}

    tasks = [asyncio.create_task(pool.run(lambda idx=idx: hold(idx), kind=kind)) for idx, kind in enumerate(kinds)]
    try:
        await asyncio.wait_for(asyncio.gather(*(event.wait() for event in started)), timeout=1)
        tasks.extend(asyncio.create_task(pool.run(dict, kind=kind)) for kind in kinds)
        await asyncio.sleep(0)

        release[1].set()
        assert await asyncio.wait_for(tasks[3], timeout=1) == {}
        assert not tasks[2].done()
        assert wakes == ["system_info"]

        release[0].set()
        assert await asyncio.wait_for(tasks[2], timeout=1) == {}
        assert wakes == ["system_info", "user_info"]
        await asyncio.gather(*tasks[:2])
    finally:
        for event in release:
            event.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        pool._executor.shutdown(wait=True)
