"""Waiting for a device without freezing the screen."""

import threading
import time

# How often it is told that it still waits
TICK_S = 0.1


def patiently(work, limit, tick):
    """Do WORK and return its result, calling TICK all the while.

    What TICK raises ends the waiting, and so does LIMIT in seconds with a
    TimeoutError. The work itself then ends by its own time limit, and nobody
    looks at it any more. Without a TICK it is just done.
    """
    if not tick:
        return work()

    result = []

    def run():
        try:
            result.append((work(), None))
        except BaseException as error:  # pylint: disable=broad-except
            result.append((None, error))

    end = time.monotonic() + limit
    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    while thread.is_alive():
        thread.join(TICK_S)

        if thread.is_alive():
            tick()

            if time.monotonic() > end:
                raise TimeoutError("not done in time")

    value, error = result[0]

    if error:
        raise error

    return value
