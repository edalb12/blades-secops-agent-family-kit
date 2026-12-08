"""The data class of a run and the one place that refuses it."""

CLASSES = ("lab", "public", "real")


def local_and_pinned(endpoint):
    """Can this endpoint be shown to be a local machine whose identity is
    pinned and checked? No endpoint can be yet: that check is not
    built ("an endpoint that is not pinned is hosted, whatever
    its address"). A declaration alone (even locality: local, with a
    pin written in it) proves nothing without that check."""
    return False


def refusal(data_class, endpoint=None):
    """None when a run of this class may go on, else why not (a short
    reason with no value in it)."""
    if not isinstance(data_class, str) or not data_class:
        return "the run has no data class (fail closed)"
    if data_class not in CLASSES:
        return "the run's data class is not one of lab, public, real"
    if data_class == "real" and not local_and_pinned(endpoint):
        return ("a real-data run is refused: its model endpoint is not "
                "local and pinned (the pin check is not built)")
    return None
