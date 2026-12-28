import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.end_headers()

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2_000_000:
                self.send_error(413)
                return
            request = json.loads(self.rfile.read(size))
            model = request["model"]
            if not isinstance(model, str):
                raise ValueError("model")
        except (TypeError, ValueError, KeyError):
            self.send_error(400)
            return

        if self.path == "/v1/messages":
            message = {
                "id": "msg_" + uuid4().hex, "type": "message", "role": "assistant", "model": model,
                "content": [], "stop_reason": None, "stop_sequence": None,
                "usage": {"input_tokens": 10, "output_tokens": 0},
            }
            events = [
                {"type": "message_start", "message": message},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Synthetic streamed reply"}},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}},
                {"type": "message_stop"},
            ]
        elif self.path == "/v1/responses":
            response = {
                "id": "resp_" + uuid4().hex, "object": "response", "created_at": 1735080000,
                "model": model, "output": [], "tools": [], "temperature": 1,
                "parallel_tool_calls": True, "tool_choice": "auto", "top_p": 1,
                "status": "in_progress", "metadata": {},
            }
            item = {"id": "msg_" + uuid4().hex, "type": "message", "role": "assistant", "content": [], "status": "in_progress"}
            part = {"type": "output_text", "text": "Synthetic streamed reply", "annotations": []}
            events = [
                {"type": "response.created", "response": response},
                {"type": "response.output_item.added", "output_index": 0, "item": item},
                {"type": "response.content_part.added", "output_index": 0, "content_index": 0, "item_id": item["id"],
                 "part": {**part, "text": ""}},
                {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "item_id": item["id"],
                 "delta": part["text"]},
                {"type": "response.output_item.done", "output_index": 0,
                 "item": {**item, "status": "completed", "content": [part]}},
                {"type": "response.completed", "response": {
                    **response, "status": "completed", "output": [{**item, "status": "completed", "content": [part]}],
                    "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                              "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}},
                }},
            ]
        else:
            self.send_error(404)
            return
        if not request.get("stream"):
            if self.path == "/v1/messages":
                reply = {**message, "content": [{"type": "text", "text": "Synthetic reply"}],
                         "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 1}}
            else:
                reply = events[-1]["response"]
            body = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"".join(
            f"event: {item['type']}\ndata: {json.dumps({**item, 'sequence_number': index})}\n\n".encode()
            for index, item in enumerate(events)
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("CK_SYNTHETIC_BIND_HOST", "0.0.0.0"), 9000), Upstream).serve_forever()
