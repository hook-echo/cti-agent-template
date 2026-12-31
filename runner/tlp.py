"""Traffic Light Protocol ordering."""

ORDER = ["clear", "green", "amber", "amber+strict", "red"]


def highest(labels):
    return max(labels, key=ORDER.index, default="clear")


def allowed(label, ceiling):
    return ORDER.index(label) <= ORDER.index(ceiling)
