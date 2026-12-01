"""The HTTP transport of the analysis backends (#97).

One POST to the provider, with the limits a hostile or broken peer cannot be trusted to
keep itself:

* the response is read in chunks and refused above `MAX_RESPONSE_BYTES` (a declared
  `Content-Length` above it is refused before any byte is read; a compressed body is
  counted after decoding), so one answer cannot fill the memory of the service;
* the whole exchange has a monotonic deadline. The `timeout` of `requests` is only the
  wait for the next byte, so a peer that sends one byte every few seconds would hold a
  worker forever;
* redirects are not followed, so the API key header cannot be replayed to another host;
* the session ignores the environment (`trust_env=False`): no `HTTP(S)_PROXY`,
  `NO_PROXY`, `.netrc` or CA bundle variable of the process changes where the key goes.
  A proxy is used only when it is configured explicitly (`GEMINI_PROXY`).

Backends take the function as an argument, so tests pass fakes and no test touches the
network.
"""

from __future__ import annotations

import json as jsonlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol

import requests
import urllib3.exceptions as urllib3_errors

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
        with requests.Session() as session:
            session.trust_env = False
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

    return post


default_post: Final[PostFunction] = make_post()
