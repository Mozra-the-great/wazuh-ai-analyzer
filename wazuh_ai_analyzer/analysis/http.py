"""The HTTP transport of the analysis backends (#97).

One POST to the provider, with the limits a hostile or broken peer cannot be trusted to
keep itself:

* the response is read in chunks and refused above `MAX_RESPONSE_BYTES` (a declared
  `Content-Length` above it is refused before any byte is read; a compressed body is
  counted after decoding), so one answer cannot fill the memory of the service;
* the whole exchange has a deadline. The `timeout` of `requests` is only the wait for the
  next byte, so a peer that sends one byte every few seconds would hold a worker forever.
  The body is checked against a monotonic deadline between chunks; the connect, TLS and
  header phase, which `requests` hands over to `urllib3` in one call, is covered by a
  watchdog timer that shuts the sockets of the exchange down when the deadline passes;
* redirects are not followed, so the API key header cannot be replayed to another host;
* the session ignores the environment (`trust_env=False`): no `HTTP(S)_PROXY`,
  `NO_PROXY`, `.netrc` or CA bundle variable of the process changes where the key goes.
  A proxy is used only when it is configured explicitly (`GEMINI_PROXY`).

Backends take the function as an argument, so tests pass fakes and no test touches the
network.
"""

from __future__ import annotations

import contextlib
import json as jsonlib
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol

import requests
import urllib3.exceptions as urllib3_errors
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

MAX_RESPONSE_BYTES: Final = 4 * 1024 * 1024
CONNECT_TIMEOUT: Final = 10.0
CHUNK_BYTES: Final = 16 * 1024


class HttpResponse(Protocol):
    """The part of a response the backends use (tests pass fakes)."""

    @property
    def status_code(self) -> int: ...

    @property
    def ok(self) -> bool: ...

    @property
    def text(self) -> str: ...

    @property
    def headers(self) -> Any: ...

    def json(self) -> Any: ...


PostFunction = Callable[..., HttpResponse]


class ResponseTooLarge(requests.RequestException):
    """The response is bigger than `MAX_RESPONSE_BYTES`."""


@dataclass(frozen=True, slots=True)
class BufferedResponse:
    """A fully read response: status, headers and a body that is known to be small."""

    status_code: int
    headers: Any
    body: bytes
    encoding: str

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    @property
    def text(self) -> str:
        try:
            return self.body.decode(self.encoding, errors="replace")
        except LookupError:  # an encoding name Python does not know
            return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return jsonlib.loads(self.text)


def _declared_length(headers: Any) -> int | None:
    try:
        return int(headers.get("Content-Length"))
    except (TypeError, ValueError):
        return None


def _as_requests_error(exc: urllib3_errors.HTTPError) -> requests.RequestException:
    """The `requests` exception that `iter_content` would have raised for `exc`.

    Reading with `read1` bypasses that translation, and the backends class `requests.Timeout`
    and `requests.ConnectionError` as `transient` (a retry), everything else as a broken answer.
    """
    if isinstance(exc, urllib3_errors.ReadTimeoutError):
        return requests.ReadTimeout(exc)
    if isinstance(exc, urllib3_errors.ProtocolError):
        return requests.exceptions.ChunkedEncodingError(exc)
    if isinstance(exc, urllib3_errors.DecodeError):
        return requests.exceptions.ContentDecodingError(exc)
    if isinstance(exc, urllib3_errors.SSLError):
        return requests.exceptions.SSLError(exc)
    return requests.ConnectionError(exc)


def read_limited(
    resp: requests.Response,
    *,
    deadline: float,
    max_bytes: int = MAX_RESPONSE_BYTES,
    monotonic: Callable[[], float] = time.monotonic,
) -> BufferedResponse:
    """Read the body of a streamed response within the size and time limits.

    Raises `ResponseTooLarge`, or `requests.Timeout` when the deadline passes.
    """
    declared = _declared_length(resp.headers)
    if declared is not None and declared > max_bytes:
        raise ResponseTooLarge(f"response of {declared} bytes is above the limit of {max_bytes}")
    chunks: list[bytes] = []
    total = 0
    while True:
        # `read1`, not `iter_content`: it returns what has arrived instead of waiting for
        # a full chunk, so a peer that sends a byte at a time is checked at every byte.
        try:
            chunk: bytes = resp.raw.read1(CHUNK_BYTES, decode_content=True)
        except urllib3_errors.HTTPError as exc:
            raise _as_requests_error(exc) from exc
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLarge(f"response is above the limit of {max_bytes} bytes")
        chunks.append(chunk)
        if monotonic() > deadline:
            raise requests.Timeout("the response did not arrive within the deadline")
    if monotonic() > deadline:
        raise requests.Timeout("the response did not arrive within the deadline")
    return BufferedResponse(
        status_code=resp.status_code,
        headers=resp.headers,
        body=b"".join(chunks),
        encoding=resp.encoding or "utf-8",
    )


class _Watchdog:
    """Shuts down the sockets of one exchange when its deadline passes.

    `requests` has no total timeout: while it waits for the status line and the headers,
    a peer that sends one byte per read timeout keeps it there for ever. The connections
    of the exchange register their sockets here (see `_tracking_adapter`); when the timer
    fires, every one of them is shut down, which wakes the blocked read with an error.
    `expired` tells the caller that this, and not a network fault, ended the exchange.
    """

    def __init__(self, timeout: float) -> None:
        self.expired = threading.Event()
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._timer = threading.Timer(timeout, self._trip)
        self._timer.daemon = True

    def add(self, sock: socket.socket | None) -> None:
        if sock is None:
            return
        with self._lock:
            self._sockets.append(sock)
            late = self.expired.is_set()
        if late:  # the deadline passed while the connection was being made
            self._shutdown(sock)

    def start(self) -> None:
        self._timer.start()

    def stop(self) -> None:
        self._timer.cancel()

    def _trip(self) -> None:
        with self._lock:
            self.expired.set()
            sockets = list(self._sockets)
        for sock in sockets:
            self._shutdown(sock)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        # The base class method, not `SSLSocket.shutdown`, which would also drop the TLS
        # object that the blocked reader is using. An `OSError` means that the socket is
        # closed already, or that its descriptor was handed to a TLS wrapper.
        with contextlib.suppress(OSError):
            socket.socket.shutdown(sock, socket.SHUT_RDWR)


def _tracking_adapter(watchdog: _Watchdog) -> HTTPAdapter:
    """An adapter whose connections hand their sockets to `watchdog`."""

    class Connection(HTTPConnection):
        def _new_conn(self) -> socket.socket:
            sock = super()._new_conn()
            watchdog.add(sock)
            return sock

    class SecureConnection(HTTPSConnection):
        def _new_conn(self) -> socket.socket:
            sock = super()._new_conn()
            watchdog.add(sock)
            return sock

        def connect(self) -> None:
            super().connect()
            watchdog.add(self.sock)  # the TLS socket that replaced the plain one

    class Pool(HTTPConnectionPool):
        ConnectionCls = Connection

    class SecurePool(HTTPSConnectionPool):
        ConnectionCls = SecureConnection

    class Adapter(HTTPAdapter):
        def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
            super().init_poolmanager(*args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {"http": Pool, "https": SecurePool}

        def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
            manager = super().proxy_manager_for(proxy, **proxy_kwargs)
            manager.pool_classes_by_scheme = {"http": Pool, "https": SecurePool}
            return manager

    return Adapter()


def make_post(
    *,
    proxy: str | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    monotonic: Callable[[], float] = time.monotonic,
) -> PostFunction:
    """A `post(url, *, json, headers, timeout)` function with the limits above.

    `timeout` (seconds) is the deadline for the whole exchange, from the connection to
    the last byte of the body. `proxy` is an explicit proxy URL for both schemes.
    """

    def post(
        url: str, *, json: dict[str, object], headers: dict[str, str], timeout: float
    ) -> HttpResponse:
        deadline = monotonic() + timeout
        watchdog = _Watchdog(timeout)
        watchdog.start()
        try:
            with requests.Session() as session:
                session.trust_env = False
                adapter = _tracking_adapter(watchdog)
                session.mount("http://", adapter)
                session.mount("https://", adapter)
                if proxy is not None:
                    session.proxies = {"http": proxy, "https": proxy}
                resp = session.post(
                    url,
                    json=json,
                    headers=headers,
                    timeout=(min(CONNECT_TIMEOUT, timeout), timeout),
                    allow_redirects=False,
                    stream=True,
                )
                try:
                    return read_limited(
                        resp, deadline=deadline, max_bytes=max_bytes, monotonic=monotonic
                    )
                finally:
                    resp.close()
        except requests.Timeout:
            raise
        except Exception as exc:
            if watchdog.expired.is_set():  # the watchdog cut the connection: say why
                raise requests.Timeout("the response did not arrive within the deadline") from exc
            raise
        finally:
            watchdog.stop()

    return post


default_post: Final[PostFunction] = make_post()
