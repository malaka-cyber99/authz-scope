"""A small client for a local Ollama model.

Talks to the Ollama HTTP API (default http://localhost:11434). temperature=0 so
the output is as stable as possible. format='json' asks Ollama to return valid
JSON, which makes parsing reliable.
"""

from __future__ import annotations

import httpx


class OllamaClient:
    def __init__(self, model: str = "qwen2.5-coder:7b",
                 base_url: str = "http://localhost:11434", timeout: float = 120.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def generate(self, prompt: str, system: str | None = None) -> str:
        """Send a prompt and return the raw text response (expected to be JSON)."""
        payload = {
            "model": self.model,
            "prompt": prompt,
            "format": "json",       # ask Ollama for valid JSON
            "stream": False,
            "options": {"temperature": 0},
        }
        if system:
            payload["system"] = system
        resp = httpx.post(f"{self.base_url}/api/generate", json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json().get("response", "")

    def is_available(self) -> bool:
        """True if the Ollama server answers. Used to fall back gracefully."""
        try:
            httpx.get(self.base_url, timeout=3.0)
            return True
        except Exception:
            return False
