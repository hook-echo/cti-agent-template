"""An adapter has a `name`, a `max_tlp`, and complete(step_id, messages, schema) -> str.

schema describes the whole reply.
An adapter may use it to restrict the model, or ignore it. The runner checks
every reply either way.

The reply is JSON text: {"output": {...}} to finish, or
{"tool_calls": [{"name": ..., "args": {...}}]} to ask for a tool.
"""


class AdapterError(Exception):
    """The model could not be reached or gave no usable reply."""
