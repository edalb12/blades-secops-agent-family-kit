"""ATT&CK technique IDs: the family's one validator
(secops_agent_core.attack), on the bundle pinned in th/config.py."""
from secops_agent_core.attack import (ID, _load, check, describe,  # noqa: F401
                                      fix, lookup, name, normalise,
                                      resolve, search, successor,
                                      swap_text, tactics, version)
