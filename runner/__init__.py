"""Runs the specs in this template. Specs hold the policy; this holds the mechanics."""


class Blocked(Exception):
    """The case cannot continue without a human."""


class SpecError(Exception):
    """A role, task, workflow or policy file is wrong."""
