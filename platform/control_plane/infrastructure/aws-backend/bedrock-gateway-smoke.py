#!/usr/bin/env python3
"""Exercise the deployed gateway with a client virtual key, using only stdlib.

Source ~/.config/ck-agentic-platform/bedrock-pilot.env before running.
No credentials are printed.
"""

import json
import os
import urllib.error
import urllib.request


def main():
    base = os.environ["OPENAI_BASE_URL"].rstrip("/")
    key = os.environ["OPENAI_API_KEY"]
    model = os.environ["CK_GATEWAY_MODEL"]
    if not base.startswith("https://"):
        raise SystemExit("OPENAI_BASE_URL must use HTTPS")

    def request(path, payload=None):
        return urllib.request.urlopen(
            urllib.request.Request(
                base + path,
                data=json.dumps(payload).encode() if payload is not None else None,
                headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
            ),
            timeout=90,
        )

    with request("/models") as response:
        models = [item["id"] for item in json.load(response)["data"]]
    if model not in models:
        raise SystemExit("Configured model is not available to this virtual key")

    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "Reply exactly: CK Bedrock gateway OK"}],
        "max_tokens": 32,
        "temperature": 0,
    }
    with request("/chat/completions", payload) as response:
        result = json.load(response)
    print(json.dumps({"model": result["model"], "reply": result["choices"][0]["message"]["content"], "usage": result.get("usage")}, ensure_ascii=False))

    chunks = []
    finished = False
    stream_payload = {
        **payload,
        "stream": True,
        "messages": [{"role": "user", "content": "Reply exactly: CK Bedrock stream OK"}],
    }
    with request("/chat/completions", stream_payload) as response:
        for line in response:
            if not line.startswith(b"data: "):
                continue
            data = line[6:].strip()
            if data == b"[DONE]":
                finished = True
                break
            event = json.loads(data)
            if "error" in event:
                raise SystemExit("Gateway returned an error during streaming")
            for choice in event.get("choices", []):
                chunks.append(choice.get("delta", {}).get("content") or "")
    if not finished or not any(chunks):
        raise SystemExit("Streaming response was incomplete")
    print(json.dumps({"streaming": "passed", "reply": "".join(chunks)}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        raise SystemExit(f"Gateway returned HTTP {error.code}") from None
