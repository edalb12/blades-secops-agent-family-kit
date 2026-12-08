"""Hunt packages: one technique or class of behaviour each."""
from . import beaconing, logons, persistence, process_pairs

PACKAGES = [process_pairs, persistence, beaconing, logons]
