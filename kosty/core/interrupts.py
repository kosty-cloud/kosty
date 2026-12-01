"""Ctrl-C / SIGTERM while an asyncio scan runs on the main thread.

kosty's console handler replaces Python's SIGINT handler, so asyncio.Runner
does not install its own (which cancels the main task). Raising
KeyboardInterrupt inside whatever task code runs left "Task exception was
never retrieved" tracebacks; the tasks are cancelled instead, and
run_async turns the cancellation into KeyboardInterrupt.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor

# signals received by the current kosty.cli.main() call (reset by it)
INTERRUPTED: list = []


def reset() -> list:
    """A new record of interrupts for one main() call."""
    global INTERRUPTED
    INTERRUPTED = []
    return INTERRUPTED


def cancel_running_loop() -> bool:
    """From a signal handler on the main thread: when an asyncio loop runs
    there, cancel its tasks (as asyncio.Runner does on Ctrl-C); True if done."""
    loop = asyncio._get_running_loop()
    if loop is None or loop.is_closed():
        return False
    if getattr(loop, '_kosty_cancelled', False):
        # a second Ctrl-C while the cancelled scan closes (its executor no
        # longer waits): cancelling again would break asyncio.run's own
        # shutdown ("Event loop stopped before Future completed")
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
    after an interrupt it waited for the AWS call in flight (minutes on a
    hanging endpoint); the calls are abandoned instead."""

    def shutdown(self, wait=True, *, cancel_futures=False):
        if INTERRUPTED:
            wait, cancel_futures = False, True
        super().shutdown(wait=wait, cancel_futures=cancel_futures)


async def _with_interruptible_executor(coro):
    asyncio.get_running_loop().set_default_executor(_InterruptibleExecutor())
    return await coro


def run_async(coro):
    """asyncio.run; a run cancelled by an interrupt ends in KeyboardInterrupt
    (click prints "Aborted!") without waiting for the AWS calls in flight."""
    try:
        return asyncio.run(_with_interruptible_executor(coro))
    except asyncio.CancelledError:
        if INTERRUPTED:
            raise KeyboardInterrupt from None
        raise
