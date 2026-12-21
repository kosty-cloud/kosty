"""Ctrl-C / SIGTERM while an asyncio scan runs.

The scan's event loop runs in a worker thread ("kosty-async"); the main
thread only sleeps until it ends, so an interrupt lands there at once, even
while a coroutine runs synchronous code (the organization paginator, a
report write) or waits on AWS. The loop's tasks are then cancelled and the
main thread raises KeyboardInterrupt without waiting for them (kosty.cli.main
abandons the threads still running). Inside --profiles worker threads the
loop runs in place: the main thread handles the signals.
"""

import asyncio
import contextvars
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# signals received by the current kosty.cli.main() call (reset by it)
INTERRUPTED: list = []


def reset() -> list:
    """A new record of interrupts for one main() call."""
    global INTERRUPTED
    INTERRUPTED = []
    return INTERRUPTED


def stop_if_interrupted() -> None:
    """Raise KeyboardInterrupt once an interrupt was received: nothing (a
    report) is written after Ctrl-C, even by a thread that has not seen it."""
    if INTERRUPTED:
        raise KeyboardInterrupt


def cancel_running_loop() -> bool:
    """From a signal handler: when the main thread itself runs an asyncio loop
    (a caller's own asyncio.run), cancel its tasks (as asyncio.Runner does on
    Ctrl-C) once; True if done."""
    loop = asyncio._get_running_loop()
    if loop is None or loop.is_closed():
        return False
    if getattr(loop, '_kosty_cancelled', False):
        # a second Ctrl-C while the cancelled scan closes: cancelling again
        # would break asyncio.run's own shutdown
        return True
    tasks = [task for task in asyncio.all_tasks(loop) if not task.done()]
    if not tasks:
        return False
    loop._kosty_cancelled = True
    for task in tasks:
        task.cancel()
    loop.call_soon_threadsafe(lambda: None)   # wake the selector
    return True


class _InterruptibleExecutor(ThreadPoolExecutor):
    """The loop's default executor (run_in_executor(None, ...): STS, the
    organization listing, AssumeRole). asyncio.run joins it when it closes:
    after an interrupt the calls in flight are abandoned instead."""

    def shutdown(self, wait=True, *, cancel_futures=False):
        if INTERRUPTED:
            wait, cancel_futures = False, True
        super().shutdown(wait=wait, cancel_futures=cancel_futures)


def _run_here(coro, box=None):
    """asyncio.run in the current thread (the loop is published in *box*)."""
    async def main():
        loop = asyncio.get_running_loop()
        loop.set_default_executor(_InterruptibleExecutor())
        if box is not None:
            box['loop'] = loop
        return await coro

    try:
        return asyncio.run(main())
    except asyncio.CancelledError:
        if INTERRUPTED:
            raise KeyboardInterrupt from None
        raise
    finally:
        coro.close()   # never awaited when cancelled before its first step: no warning


def _cancel_loop(box) -> None:
    loop = box.get('loop')
    if loop is None:
        return

    def cancel_all():
        for task in asyncio.all_tasks(loop):
            task.cancel()
    try:
        loop.call_soon_threadsafe(cancel_all)
    except RuntimeError:   # already closed
        pass


def run_async(coro):
    """asyncio.run off the main thread; KeyboardInterrupt at once on Ctrl-C /
    SIGTERM (click prints "Aborted!"), without waiting for the AWS calls in
    flight or synchronous code inside the coroutines."""
    if threading.current_thread() is not threading.main_thread():
        return _run_here(coro)
    box = {}

    def work():
        try:
            box['result'] = _run_here(coro, box)
        except BaseException as exc:   # noqa: BLE001 - re-raised on the main thread
            box['error'] = exc
    worker = threading.Thread(target=contextvars.copy_context().run, args=(work,), name='kosty-async', daemon=True)
    try:
        worker.start()   # inside the try: a Ctrl-C during the start cancels too
        while worker.is_alive():
            stop_if_interrupted()   # an interrupt swallowed elsewhere (a finalizer) still stops
            time.sleep(0.05)
    except KeyboardInterrupt:
        if worker.ident is None:
            coro.close()   # never started
        _cancel_loop(box)
        raise
    if 'error' in box:
        raise box['error']
    return box.get('result')
