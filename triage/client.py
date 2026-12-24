"""A small client for Ollama on this computer. There is no option for a remote server: incident data stays local."""
from __future__ import annotations

import json
import time
import urllib.request

URL = "http://127.0.0.1:11434/api/chat"
MODEL = "qwen3:4b"
MAX_REPLY = 200_000  # bytes
# no proxy: a proxy setting on the computer must not send incidents elsewhere
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(system: str, user: str, schema: dict, model: str = MODEL, timeout: int = 120, think: bool = False) -> tuple[dict | None, str, float]:
    """Returns (answer or None, raw text or error, seconds). Temperature 0 and a fixed seed keep answers close, but the same input can still give other words."""
    body = {"model": model, "stream": False, "think": think, "keep_alive": "10m", "format": schema,
            "options": {"temperature": 0, "seed": 42, "num_ctx": 4096, "num_predict": 3000 if think else 450},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    request = urllib.request.Request(URL, json.dumps(body).encode(), {"Content-Type": "application/json"})
    start = time.monotonic()
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            text = json.loads(response.read(MAX_REPLY))["message"]["content"]
    except (OSError, ValueError, KeyError) as error:
        return None, f"AI unavailable: {type(error).__name__}", time.monotonic() - start
    seconds = time.monotonic() - start
    try:
        answer = json.loads(text)
    except ValueError:
        return None, text, seconds
    return (answer if isinstance(answer, dict) else None), text, seconds
