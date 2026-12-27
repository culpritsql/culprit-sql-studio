"""A live test can ask for a restart of its server. Whoever owns the container does it, so the test never runs Docker."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import socket
import threading

LOOK_AGAIN_SECONDS = 0.2


@contextmanager
def restarts_on_request(restart):
    """Restart the owned server for each connection to a local port, and answer with the port it's published on then.

    Yields what the test needs in its environment. `restart` returns the published port."""
    ended = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(max_workers=1) as worker:
        listener.settimeout(LOOK_AGAIN_SECONDS)

        def serve():
            while not ended.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                # Without an answer the test fails, and the reason comes from here.
                with client:
                    client.sendall(str(restart()).encode())

        served = worker.submit(serve)
        try:
            yield {"CULPRIT_SMOKE_RESTART": str(listener.getsockname()[1])}
        finally:
            ended.set()
            served.result()
