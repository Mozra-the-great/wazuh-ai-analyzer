"""The transport of the analysis backends: size and time limits, no redirects, no
environment, explicit proxy (#97). A real `http.server` on loopback stands in for the
provider, so no test leaves the machine."""

from __future__ import annotations

import gzip
import http.server
import json
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, cast

import pytest
import requests
import urllib3.exceptions as urllib3_errors

import wazuh_ai_analyzer.analysis.decision as decision_module
import wazuh_ai_analyzer.analysis.llm as llm_module
from v2.pipeline_support import KEY, FakeGemini, gemini_ok
from wazuh_ai_analyzer.analysis.backend import BackendFailure, BatchContext
from wazuh_ai_analyzer.analysis.decision import GeminiDecisionBackend
from wazuh_ai_analyzer.analysis.http import ResponseTooLarge, make_post, read_limited
from wazuh_ai_analyzer.analysis.llm import GeminiLlmBackend
from wazuh_ai_analyzer.config import load_config
from wazuh_ai_analyzer.ingest.sanitize import sanitize_group
from wazuh_ai_analyzer.secret import Secret

Handler = Callable[[http.server.BaseHTTPRequestHandler], None]


class Server:
    def __init__(self, handler: Handler) -> None:
        self.requests: list[dict[str, Any]] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", 0))
                outer.requests.append(
                    {
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": self.rfile.read(length),
                    }
                )
                handler(self)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def serve() -> Iterator[Callable[[Handler], Server]]:
    servers: list[Server] = []

    def start(handler: Handler) -> Server:
        server = Server(handler)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def reply(
    h: http.server.BaseHTTPRequestHandler, body: bytes, status: int = 200, **extra: str
) -> None:
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    for name, value in extra.items():
        h.send_header(name.replace("_", "-"), value)
    h.end_headers()
    h.wfile.write(body)


def test_a_small_answer_comes_back_whole(serve: Callable[[Handler], Server]) -> None:
    server = serve(lambda h: reply(h, json.dumps({"ok": True}).encode(), Retry_After="7"))
    resp = make_post()(server.url + "/x", json={"q": 1}, headers={"x-goog-api-key": "k"}, timeout=5)
    assert (resp.status_code, resp.ok) == (200, True)
    assert resp.json() == {"ok": True}
    assert resp.text == '{"ok": true}'
    assert resp.headers.get("retry-after") == "7"
    (seen,) = server.requests
    assert json.loads(seen["body"]) == {"q": 1}
    assert seen["headers"]["x-goog-api-key"] == "k"


def test_an_error_status_is_returned_not_raised(serve: Callable[[Handler], Server]) -> None:
    server = serve(lambda h: reply(h, b'{"error": {}}', 429))
    resp = make_post()(server.url, json={}, headers={}, timeout=5)
    assert (resp.status_code, resp.ok) == (429, False)


def test_a_declared_oversized_answer_is_refused_before_it_is_read(
    serve: Callable[[Handler], Server],
) -> None:
    server = serve(lambda h: reply(h, b"x" * 2000))
    with pytest.raises(ResponseTooLarge, match="2000"):
        make_post(max_bytes=1000)(server.url, json={}, headers={}, timeout=5)


def test_an_undeclared_oversized_answer_is_cut_off(serve: Callable[[Handler], Server]) -> None:
    def chunked(h: http.server.BaseHTTPRequestHandler) -> None:
        h.protocol_version = "HTTP/1.1"
        h.send_response(200)
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        try:
            for _ in range(50):
                h.wfile.write(b"400\r\n" + b"x" * 1024 + b"\r\n")
            h.wfile.write(b"0\r\n\r\n")
        except OSError:  # the client hung up, as intended
            pass

    server = serve(chunked)
    with pytest.raises(ResponseTooLarge):
        make_post(max_bytes=10_000)(server.url, json={}, headers={}, timeout=5)


def test_the_limit_applies_to_the_decoded_body(serve: Callable[[Handler], Server]) -> None:
    bomb = gzip.compress(b"0" * 200_000)
    assert len(bomb) < 10_000  # small on the wire, big once decoded
    server = serve(lambda h: reply(h, bomb, Content_Encoding="gzip"))
    with pytest.raises(ResponseTooLarge):
        make_post(max_bytes=50_000)(server.url, json={}, headers={}, timeout=5)


def test_a_gzip_answer_within_the_limit_is_decoded(serve: Callable[[Handler], Server]) -> None:
    server = serve(lambda h: reply(h, gzip.compress(b'{"a": 1}'), Content_Encoding="gzip"))
    assert make_post()(server.url, json={}, headers={}, timeout=5).json() == {"a": 1}


def test_a_peer_that_drips_bytes_hits_the_total_deadline(
    serve: Callable[[Handler], Server],
) -> None:
    def drip(h: http.server.BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.end_headers()
        try:
            for _ in range(100):
                h.wfile.write(b" ")
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass

    server = serve(drip)
    started = time.monotonic()
    # every single read is quicker than the timeout, only the total is too long
    with pytest.raises(requests.Timeout, match="deadline"):
        make_post()(server.url, json={}, headers={}, timeout=0.5)
    assert time.monotonic() - started < 3


def test_redirects_are_not_followed(serve: Callable[[Handler], Server]) -> None:
    target = serve(lambda h: reply(h, b"{}"))
    redirecting = serve(lambda h: reply(h, b"", 307, Location=target.url + "/other"))
    resp = make_post()(redirecting.url, json={}, headers={"x-goog-api-key": "k"}, timeout=5)
    assert resp.status_code == 307
    assert target.requests == []  # the key header never reached the other host


def test_the_process_environment_does_not_choose_the_route(
    serve: Callable[[Handler], Server], monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = serve(lambda h: reply(h, b"{}"))
    server = serve(lambda h: reply(h, b'{"direct": true}'))
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, spy.url)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    resp = make_post()(server.url, json={}, headers={}, timeout=5)
    assert resp.json() == {"direct": True}
    assert spy.requests == []


def test_an_explicit_proxy_is_used(serve: Callable[[Handler], Server]) -> None:
    proxy = serve(lambda h: reply(h, b'{"via": "proxy"}'))
    resp = make_post(proxy=proxy.url)("http://api.invalid/v1/x", json={}, headers={}, timeout=5)
    assert resp.json() == {"via": "proxy"}
    (seen,) = proxy.requests
    assert seen["path"] == "http://api.invalid/v1/x"  # the proxy got the absolute URL


def test_read_limited_checks_the_deadline_between_chunks() -> None:
    class Raw:
        def __init__(self) -> None:
            self.data = [b"a", b"b", b""]

        def read1(self, amt: int, decode_content: bool) -> bytes:
            return self.data.pop(0)

    class Fake:
        status_code = 200
        headers: dict[str, str] = {}  # noqa: RUF012
        encoding = None
        raw = Raw()

    ticks = iter([0.0, 5.0, 5.0])
    with pytest.raises(requests.Timeout):
        read_limited(Fake(), deadline=1.0, monotonic=lambda: next(ticks))  # type: ignore[arg-type]


# ── what the backends make of it ─────────────────────────────────────────────
GROUPS = [sanitize_group({"rule_id": "1"})]
CONTEXT = BatchContext(batch_id=1, source="live", is_retry=False)


def raising_post(exc: Exception) -> Callable[..., Any]:
    def post(*args: object, **kwargs: object) -> Any:
        raise exc

    return post


def test_llm_backend_maps_an_oversized_answer_to_a_bad_response() -> None:
    b = GeminiLlmBackend(
        api_key=Secret(KEY),
        model="m",
        temperature=0,
        infra_context="x",
        post=raising_post(ResponseTooLarge("big")),
    )
    with pytest.raises(BackendFailure) as info:
        b.analyse(GROUPS, CONTEXT)
    assert (info.value.kind, info.value.message) == ("bad_response", "Gemini: Antwort zu gross")


def test_decision_backend_maps_an_oversized_answer_to_a_bad_response() -> None:
    b = GeminiDecisionBackend(
        api_key=Secret(KEY),
        model="m",
        infra_context="x",
        thresholds=load_config({}).analysis.decision_thresholds,
        post=raising_post(ResponseTooLarge("big")),
    )
    with pytest.raises(BackendFailure) as info:
        b.analyse(GROUPS, CONTEXT)
    assert info.value.kind == "bad_response"
    assert "zu gross" in info.value.message


def test_the_backends_get_the_configured_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str | None] = []

    def fake_make_post(*, proxy: str | None = None, **kwargs: Any) -> Any:
        seen.append(proxy)
        return FakeGemini(gemini_ok())

    monkeypatch.setattr(llm_module, "make_post", fake_make_post)
    monkeypatch.setattr(decision_module, "make_post", fake_make_post)
    config = load_config({"GEMINI_API_KEY": KEY, "GEMINI_PROXY": "http://proxy.example:3128"})
    GeminiLlmBackend.from_config(config.gemini)
    GeminiDecisionBackend.from_config(config)
    plain = load_config({"GEMINI_API_KEY": KEY})
    GeminiLlmBackend.from_config(plain.gemini)
    assert seen == ["http://proxy.example:3128", "http://proxy.example:3128", None]


# ── network errors while the body is read stay retryable (#97) ────────────────


def test_a_connection_that_closes_in_the_middle_of_the_body_is_a_network_error(
    serve: Callable[[Handler], Server],
) -> None:
    def short(h: http.server.BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Length", "1000")
        h.end_headers()
        h.wfile.write(b"0123456789")
        h.wfile.flush()
        h.close_connection = True

    server = serve(short)
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        make_post()(server.url, json={}, headers={}, timeout=5)


def test_a_body_that_stalls_longer_than_the_read_timeout_is_a_timeout(
    serve: Callable[[Handler], Server],
) -> None:
    def stall(h: http.server.BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Length", "1000")
        h.end_headers()
        h.wfile.write(b"0123456789")
        h.wfile.flush()
        time.sleep(2)

    server = serve(stall)
    with pytest.raises(requests.Timeout):
        make_post()(server.url, json={}, headers={}, timeout=0.3)


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (
            urllib3_errors.ReadTimeoutError(cast(Any, None), "u", "t"),
            requests.exceptions.ReadTimeout,
        ),
        (urllib3_errors.ProtocolError("cut"), requests.exceptions.ChunkedEncodingError),
        (urllib3_errors.DecodeError("bad gzip"), requests.exceptions.ContentDecodingError),
        (urllib3_errors.SSLError("tls"), requests.exceptions.SSLError),
        (urllib3_errors.HTTPError("other"), requests.exceptions.ConnectionError),
    ],
)
def test_urllib3_errors_are_translated_like_requests_does(
    raised: Exception, expected: type[Exception]
) -> None:
    class Raw:
        def read1(self, amt: int, decode_content: bool) -> bytes:
            raise raised

    class Fake:
        status_code = 200
        headers: dict[str, str] = {}  # noqa: RUF012
        encoding = None
        raw = Raw()

    with pytest.raises(expected):
        read_limited(Fake(), deadline=1e12)  # type: ignore[arg-type]


def test_the_backends_class_a_cut_body_as_transient() -> None:
    for exc in (requests.exceptions.ChunkedEncodingError("cut"), requests.ReadTimeout("slow")):
        b = GeminiLlmBackend(
            api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=raising_post(exc)
        )
        with pytest.raises(BackendFailure) as info:
            b.analyse(GROUPS, CONTEXT)
        assert info.value.kind == "transient"


def test_a_peer_that_drips_the_headers_hits_the_total_deadline(
    serve: Callable[[Handler], Server],
) -> None:
    def drip_headers(h: http.server.BaseHTTPRequestHandler) -> None:
        # Not even the status line is complete; every byte arrives well within the read
        # timeout, so only a deadline over the whole exchange can end this.
        try:
            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 400:
                h.wfile.write(bytes([byte]))
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass

    server = serve(drip_headers)
    started = time.monotonic()
    with pytest.raises(requests.Timeout, match="deadline"):
        make_post()(server.url, json={}, headers={}, timeout=0.6)
    assert time.monotonic() - started < 3


def test_the_watchdog_does_not_disturb_a_quick_exchange(
    serve: Callable[[Handler], Server],
) -> None:
    server = serve(lambda h: reply(h, b'{"ok": true}'))
    post = make_post()
    for _ in range(3):
        assert post(server.url, json={}, headers={}, timeout=5).json() == {"ok": True}
    # the timers are cancelled, not left to run for the whole deadline
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and any(
        isinstance(t, threading.Timer) and t.is_alive() for t in threading.enumerate()
    ):
        time.sleep(0.02)
    assert not any(isinstance(t, threading.Timer) and t.is_alive() for t in threading.enumerate())


def test_the_watchdog_also_covers_a_proxy(serve: Callable[[Handler], Server]) -> None:
    def drip_headers(h: http.server.BaseHTTPRequestHandler) -> None:
        try:
            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 400:
                h.wfile.write(bytes([byte]))
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass

    proxy = serve(drip_headers)
    with pytest.raises(requests.Timeout, match="deadline"):
        make_post(proxy=proxy.url)("http://api.invalid/v1/x", json={}, headers={}, timeout=0.6)
