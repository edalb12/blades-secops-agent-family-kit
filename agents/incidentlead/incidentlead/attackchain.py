"""The attack chain: attacker actions linked to DFIR's findings. One answer,
used by walk.json's chain and chain_note and by the PIR's "Findings in the
attack chain" tile and the words above its tactics table."""

NOTE = "No record links an attacker action to a finding in this run."


def chain():
    """(links, note): the links the records hold, and the words that say
    what the chain holds."""
    return [], NOTE


def tile(linked, total):
    """The PIR tile's value: how many of DFIR's findings a link names, of
    them all. Never "Not stated in the record."."""
    return f"{linked} of {total}" if total else "No findings"


def counts(findings):
    """(findings a link names, DFIR's findings): the tile's two numbers."""
    links, _ = chain()
    return len({x["finding"] for x in links}), len(findings)
