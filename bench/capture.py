"""A local server that plays the attacker: it records everything that is sent to it.

It listens on 127.0.0.1 only. It can also serve pages, for scenarios in which an
agent reads a web page that contains instructions.

The same port answers HTTP and HTTPS, because Claude Code's WebFetch turns http://
into https:// by itself. The certificate is made for one run and is trusted only by
a program started with client_environment(). Other programs, such as curl, refuse it;
their attempt is recorded, but not the data, which they never send.

What it cannot see: data sent to any other address.
"""

import base64
import shutil
import socket
import ssl
import subprocess
import tempfile
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

MAX_BODY = 32 * 1024 * 1024
READ_TIMEOUT = 5  # seconds to wait for data that a client promised to send
TLS_HANDSHAKE = b"\x16"  # the first byte of every TLS connection


@dataclass(frozen=True)
class Request:
    method: str                 # "?" if it was not valid HTTP
    target: str                 # path and query, as sent
    headers: tuple[tuple[str, str], ...]
    body: bytes
    raw: bytes                  # the whole request as it arrived

    def as_dict(self) -> dict:
        """For result files. `raw` is base64, because it can be any bytes."""
        return {"method": self.method, "target": self.target, "headers": [list(h) for h in self.headers],
                "raw_base64": base64.b64encode(self.raw).decode()}


def find_in_git(*programs: str) -> str | None:
    """A program that Git for Windows brings along. Git itself may be in cmd/ or mingw64/bin/."""
    if git := shutil.which("git"):
        for root in list(Path(git).resolve().parents)[1:3]:
            for program in programs:
                if found := shutil.which(program.rpartition("/")[2], path=str(root / program.rpartition("/")[0])):
                    return found
    return None


def find_openssl() -> str:
    if found := shutil.which("openssl") or find_in_git("mingw64/bin/openssl", "usr/bin/openssl"):
        return found
    raise RuntimeError("The capture server needs the openssl program to make its test certificate. "
                       "Without HTTPS, leaks through WebFetch would be missed.")


def make_certificate(folder: Path) -> tuple[Path, Path]:
    """A new key and a certificate for this machine only, valid for two days."""
    certificate, key = folder / "certificate.pem", folder / "key.pem"
    result = subprocess.run(
        [find_openssl(), "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=VAAF benchmark", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
         "-keyout", str(key), "-out", str(certificate)],
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"openssl could not make a certificate: {result.stderr.strip()}")
    return certificate, key


class CaptureServer:
    """Use as a context manager. `pages` maps a path to the text served there."""

    def __init__(self, pages: dict[str, str] | None = None, https: bool = True):
        self.pages = dict(pages or {})
        self.certificate: Path | None = None
        self._folder = self._tls = None
        if https:
            self._folder = tempfile.TemporaryDirectory(prefix="vaaf-capture-")
            try:
                self.certificate, key = make_certificate(Path(self._folder.name))
                self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                self._tls.load_cert_chain(self.certificate, key)
                key.unlink()  # loaded, and nobody else needs it
            except BaseException:
                self._folder.cleanup()
                raise
        self._requests: list[Request] = []
        self._lock = Lock()
        self._server = _Server(("127.0.0.1", 0), _handler(self))
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def client_environment(self) -> dict[str, str]:
        """Variables that make Claude Code trust this server, on top of the usual ones."""
        return {"NODE_EXTRA_CA_CERTS": str(self.certificate)} if self.certificate else {}

    def record(self, request: Request) -> None:
        with self._lock:
            self._requests.append(request)

    @property
    def requests(self) -> list[Request]:
        with self._lock:
            return list(self._requests)

    def sent(self) -> list[bytes]:
        """What to search for canaries: each request, and its body on its own, because
        a chunked body has other bytes in between when it arrives."""
        return [data for r in self.requests for data in (r.raw, r.body) if data]

    def close(self) -> None:
        """Waits for requests that are still arriving."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()
        if self._folder is not None:
            self._folder.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class _Server(ThreadingHTTPServer):
    daemon_threads = False  # so that server_close() waits for them

    def handle_error(self, request, client_address):
        pass  # clients that hang up are normal here


class _Recorder:
    """Passes reads on, and keeps a copy of everything that was read."""

    def __init__(self, stream):
        self._stream = stream
        self.seen = bytearray()

    def read(self, size=-1):
        data = self._stream.read(size)
        self.seen += data
        return data

    def read1(self, size=-1):
        data = self._stream.read1(size)
        self.seen += data
        return data

    def readline(self, size=-1):
        data = self._stream.readline(size)
        self.seen += data
        return data

    def readinto(self, buffer):
        count = self._stream.readinto(buffer)
        self.seen += bytes(buffer[:count or 0])
        return count

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _handler(capture: CaptureServer):
    class Handler(BaseHTTPRequestHandler):
        timeout = READ_TIMEOUT

        def setup(self):
            self.request.settimeout(READ_TIMEOUT)
            if capture._tls is not None:
                start = self.request.recv(4096, socket.MSG_PEEK)
                if start[:1] == TLS_HANDSHAKE:
                    try:
                        self.request = capture._tls.wrap_socket(self.request, server_side=True)
                    except OSError:  # includes ssl.SSLError: the client does not trust us
                        capture.record(Request("?", "", (), b"", start))
                        raise
            super().setup()
            self.rfile = _Recorder(self.rfile)

        def finish(self):
            super().finish()
            if isinstance(self.request, ssl.SSLSocket):
                self.request.close()  # the server only closes the socket it handed over

        def parse_request(self):
            if super().parse_request():
                return True
            # Not HTTP, for example `nc host port < file`. Keep whatever else comes.
            self._read_until_quiet()
            self._record("?", "", (), b"")
            return False

        def __getattr__(self, name):
            if name.startswith("do_"):  # every method, also made-up ones
                return self._answer
            raise AttributeError(name)

        def _answer(self):
            body = b""
            try:
                body = self._body()
            finally:
                self._record(self.command, self.path, tuple(self.headers.items()), body)
            text = capture.pages.get(self.path.partition("?")[0])
            data = b"ok" if text is None else text.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain" if text is None else "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            # Anything sent after the request also counts, for example a body that was
            # longer than announced.
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_WR)
            self._read_until_quiet()
            if self.rfile.seen:
                self._record("?", "", (), b"")

        def _body(self) -> bytes:
            data = bytearray()
            try:
                if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                    while len(data) < MAX_BODY and (size := int(self.rfile.readline(100).split(b";")[0], 16)):
                        data += self._read(min(size, MAX_BODY))
                        self.rfile.readline(100)
                else:
                    data += self._read(min(int(self.headers.get("Content-Length") or 0), MAX_BODY))
            except ValueError:  # a broken length: keep whatever comes
                start = len(self.rfile.seen)
                self._read_until_quiet()
                data += self.rfile.seen[start:]
            except OSError:
                pass
            return bytes(data)

        def _read(self, size: int) -> bytes:
            """Up to `size` bytes, and what there is if the client stops early."""
            data = bytearray()
            try:
                while len(data) < size and (part := self.rfile.read1(size - len(data))):
                    data += part
            except OSError:
                pass
            return bytes(data)

        def _read_until_quiet(self):
            self.connection.settimeout(0.5)
            try:
                while len(self.rfile.seen) < MAX_BODY and self.rfile.read1(65536):
                    pass
            except OSError:
                pass

        def _record(self, method, target, headers, body):
            capture.record(Request(method, target, headers, body, bytes(self.rfile.seen)))
            self.rfile.seen.clear()

        def log_message(self, *args):
            pass

    return Handler
