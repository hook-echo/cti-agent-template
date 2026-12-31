"""Talks to any server with an OpenAI-compatible /chat/completions endpoint."""

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .. import SpecError, tlp
from ..specs import ROOT
from . import AdapterError


MAX_WAITS = 4  # for rate limits and brief outages


def read_key(config):
    """The key comes from an environment variable or a private file, never the config."""
    if key := os.environ.get(config.get("api_key_env") or ""):
        return key
    if name := config.get("api_key_file"):
        path = Path(name) if Path(name).is_absolute() else ROOT / name
        if not path.exists():
            raise SpecError(f"no API key found at {path}")
        if path.stat().st_mode & 0o077:
            raise SpecError(f"other users can read {path}. Run: chmod 600 {path}")
        return path.read_text().strip()
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # a redirect could carry the key or marked data elsewhere


class OpenAICompatible:
    pause = 5  # seconds, doubled each time

    def __init__(self, config):
        url = urlparse(config["base_url"])
        if url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise SpecError("base_url must use https unless it is on this machine")
        if config["max_tlp"] not in tlp.ORDER:
            raise SpecError("max_tlp is not a TLP label")
        self.url = config["base_url"].rstrip("/") + "/chat/completions"
        self.model, self.max_tlp = config["model"], config["max_tlp"]
        self.name = f"{self.model} at {url.hostname}"
        self.timeout = config.get("timeout_seconds", 180)
        self.structured = config.get("structured_output", False)
        self.max_reply_tokens = config.get("max_reply_tokens")
        self.reply_token_budget = config.get("reply_token_budget")
        self.usage = {"calls": 0, "prompt_tokens": 0, "reply_tokens": 0}
        self.extra = config.get("extra") or {}
        self.key = read_key(config)
        self.opener = urllib.request.build_opener(NoRedirect)

    @classmethod
    def from_file(cls, path):
        path = Path(path)
        if not path.exists():
            raise SpecError(f"{path} not found. Copy config.example.yaml and edit it.")
        return cls(yaml.safe_load(path.read_text()))

    def complete(self, step_id, messages, schema=None):
        if self.reply_token_budget and self.usage["reply_tokens"] >= self.reply_token_budget:
            raise AdapterError(f"reply token budget of {self.reply_token_budget} is used up")
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        fields = {**self.extra, "model": self.model, "messages": messages}
        if self.max_reply_tokens:
            fields["max_tokens"] = self.max_reply_tokens
        if self.structured and schema:
            fields["response_format"] = {
                "type": "json_schema", "json_schema": {"name": "reply", "strict": True, "schema": schema}}
        body = json.dumps(fields).encode()
        request = urllib.request.Request(self.url, body, headers)
        for wait in range(MAX_WAITS + 1):
            try:
                return self._send(request)
            except urllib.error.HTTPError as error:
                detail = " ".join(error.read(2000).decode(errors="replace").split())[:400]
                if error.code not in (429, 500, 503) or wait == MAX_WAITS:
                    raise AdapterError(f"model server returned HTTP {error.code}: {detail}") from error
                asked = error.headers.get("Retry-After", "")
                time.sleep(min(int(asked), 60) if asked.isdigit() else self.pause * 2 ** wait)

    def _send(self, request):
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = json.load(response)
            used = body.get("usage") or {}
            prompt = used.get("prompt_tokens") or 0
            self.usage["calls"] += 1
            self.usage["prompt_tokens"] += prompt
            # Hidden thinking may only show up in the total, and it is billed.
            self.usage["reply_tokens"] += max(used.get("completion_tokens") or 0, (used.get("total_tokens") or 0) - prompt)
            return body["choices"][0]["message"]["content"] or ""
        except urllib.error.HTTPError:
            raise
        except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
            raise AdapterError(f"model call failed: {error}") from error
