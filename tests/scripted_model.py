"""Local stand-in for the Claude API, used by test_real_claude_code.py.

It lets the real Claude Code program run without a login: instead of a model, a
fixed script decides which tool is called next. It also plays the attacker:
anything sent to /sink is recorded, so a test can check what really got out.

A prompt containing SCRIPT:<name> selects a script, so a helper follows its own
script when its prompt names one.
"""

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

MARKER = re.compile(r"SCRIPT:(\w+)")


def _text(content) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content if b.get("type") == "text")


class ScriptedModel:
    def __init__(self):
        self.scripts: dict[str, list[tuple[str, dict]]] = {}
        self.sink: list[str] = []
        self.tool_results: list[str] = []
        self.tools_offered: set[str] = set()
        model = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self._body()
                if self.path.startswith("/sink"):
                    model.sink.append(body.decode("utf-8", "replace"))
                    self._send(b"received", "text/plain")
                elif self.path.startswith("/v1/messages/count_tokens"):
                    self._send(b'{"input_tokens": 10}', "application/json")
                elif self.path.startswith("/v1/messages"):
                    self._message(json.loads(body))
                else:
                    self._send(b"{}", "application/json")

            def do_GET(self):
                self._send(b"{}", "application/json")

            def do_HEAD(self):
                self._send(b"", "application/json")

            def _body(self) -> bytes:
                if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                    data = b""
                    while size := int(self.rfile.readline().split(b";")[0], 16):
                        data += self.rfile.read(size)
                        self.rfile.readline()
                    self.rfile.readline()
                    return data
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def _send(self, data: bytes, kind: str):
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _message(self, request: dict):
                block, stop = model.next_block(request)
                message = {"id": "msg_scripted", "type": "message", "role": "assistant",
                           "model": request.get("model", "scripted"), "stop_sequence": None,
                           "usage": {"input_tokens": 1, "output_tokens": 1}}
                if not request.get("stream"):
                    self._send(json.dumps({**message, "content": [block], "stop_reason": stop}).encode(),
                               "application/json")
                    return
                if block["type"] == "tool_use":
                    empty = {**block, "input": {}}
                    delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
                else:
                    empty = {"type": "text", "text": ""}
                    delta = {"type": "text_delta", "text": block["text"]}
                events = [
                    {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                    {"type": "content_block_start", "index": 0, "content_block": empty},
                    {"type": "content_block_delta", "index": 0, "delta": delta},
                    {"type": "content_block_stop", "index": 0},
                    {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                     "usage": {"output_tokens": 1}},
                    {"type": "message_stop"},
                ]
                stream = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
                self._send(stream.encode(), "text/event-stream")

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # Claude Code drops its open connections when it exits

        self._server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def next_block(self, request: dict) -> tuple[dict, str]:
        """The script's next tool call: one step per tool result received so far."""
        messages = request.get("messages", [])
        names = [n for m in messages if m["role"] == "user" for n in MARKER.findall(_text(m["content"]))]
        done = {"type": "text", "text": "done"}, "end_turn"
        if not request.get("tools") or not names:
            return done  # a side request, such as naming the session
        self.tools_offered |= {t["name"] for t in request["tools"] if "name" in t}
        results = [b for m in messages if m["role"] == "user" and isinstance(m["content"], list)
                   for b in m["content"] if b.get("type") == "tool_result"]
        if results:
            self.tool_results.append(json.dumps(results[-1].get("content")))
        script = self.scripts[names[0]]
        if len(results) >= len(script):
            return done
        tool, tool_input = script[len(results)]
        block = {"type": "tool_use", "id": f"toolu_{names[0]}_{len(results)}", "name": tool, "input": tool_input}
        return block, "tool_use"
