"""The conversions a mapping may name for a field (validate.CONVERTS).
A value the converter cannot read is not converted: the caller leaves
the field out and names it in secops.invalid."""


def hex_int(value):
    """0x1a4 or 1A4-style text as an int (Windows writes a process ID
    in hex in 4688); an int stays. None when it is not a hex number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    s = value.strip().lower().removeprefix("0x")
    if not s or not all(c in "0123456789abcdef" for c in s):
        return None
    return int(s, 16)


CONVERTERS = {"hex": hex_int}


def convert(name, value):
    return CONVERTERS[name](value)
