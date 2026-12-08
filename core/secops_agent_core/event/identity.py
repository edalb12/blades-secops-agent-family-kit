"""Identity: a name, a realm, a stable ID, a kind."""
from dataclasses import dataclass

from .fields import IDENTITY_KINDS

JOIN_STRENGTHS = ("exact", "mapped", "weak")


@dataclass(frozen=True, slots=True)
class Identity:
    """name: as the source spells it. realm: the domain, the host for
    a local account, the tenant, the org or the AWS account. id: the
    SID, the Entra object ID, Okta's actor.id, AWS's principalId.
    kind: user, service or machine. An identity needs a name or an
    ID; one with neither is absent (the field is left out), never
    "nobody"."""
    name: str | None = None
    realm: str | None = None
    id: str | None = None
    kind: str | None = None

    def __post_init__(self):
        for k in ("name", "realm", "id", "kind"):
            v = getattr(self, k)
            if v is not None and not isinstance(v, str):
                raise ValueError(f"identity {k} is not text")
            if v is not None and not v.strip():
                object.__setattr__(self, k, None)
        if self.kind is not None and self.kind not in IDENTITY_KINDS:
            raise ValueError(f"identity kind {self.kind!r} is not in "
                             f"{IDENTITY_KINDS}")
        if self.name is None and self.id is None:
            raise ValueError("an identity needs a name or an ID")

    def to_dict(self):
        return {k: getattr(self, k) for k in ("name", "realm", "id", "kind")
                if getattr(self, k) is not None}

    @classmethod
    def from_dict(cls, d):
        if not isinstance(d, dict) or set(d) - {"name", "realm", "id", "kind"}:
            raise ValueError("an identity is a name, realm, id and kind")
        return cls(**d)
