"""The root of DFIR's own caches: $DFIR_CACHE when it is
set, else ~/.cache/dfir-agent. Read when a module that keeps
a cache is imported (disk, triage's hunt cache, memory, intel). Point
it at a scratch disk for a large hunt, so its EVTX mirror and
collection logs never land on the root disk."""
import os
from pathlib import Path


def cache_root():
    v = os.environ.get("DFIR_CACHE")
    return Path(v).expanduser() if v else Path.home() / ".cache" / "dfir-agent"
