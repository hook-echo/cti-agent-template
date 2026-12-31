"""Plays back recorded replies, so the workflow can run offline and be tested."""

import json
from pathlib import Path

import yaml

from . import AdapterError


class Replay:
    name = "replay"
    max_tlp = "red"  # nothing leaves this machine

    def __init__(self, source):
        self.turns = yaml.safe_load(Path(source).read_text()) if isinstance(source, (str, Path)) else source
        self.position = {}

    def complete(self, step_id, messages, schema=None):
        index = self.position.get(step_id, 0)
        turns = self.turns.get(step_id, [])
        if index >= len(turns):
            raise AdapterError(f"no recorded reply {index + 1} for step {step_id}")
        self.position[step_id] = index + 1
        return json.dumps(turns[index])
