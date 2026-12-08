"""The approved environment profile."""
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import loader, mappings, runclass
from . import settings as config

_SHA = re.compile(r"^[0-9a-f]{64}$")
SENSITIVE_LISTS = ("realms", "tenant_ids", "host_suffixes")


class ProfileError(Exception):
    """The run is refused. Fail closed."""


@dataclass(frozen=True)
class Approved:
    profile: dict
    sha256: str
    mapping_digests: tuple
    approval: dict

    @property
    def id(self):
        return self.profile["id"]

    @property
    def data_class(self):
        return self.profile["data_class"]

    @property
    def index(self):
        return self.profile["source"]["scope"]["index"]

    @property
    def host_form(self):
        return self.profile["source"].get("host_form", "lower")

    def header(self):
        return {"profile": {
            "id": self.id, "sha256": self.sha256,
            "mappings": [{"name": n, "digest": d}
                         for n, d in self.mapping_digests],
            "data_class": self.data_class}}


def _private(path):
    """A profile and its approval are mode 600 and plain files."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        raise ProfileError("a profile file is missing or unreadable") from None
    if not stat.S_ISREG(st.st_mode):
        raise ProfileError("a profile file is not a plain file")
    if st.st_mode & 0o077:
        raise ProfileError("a profile file must be mode 600")


def _read(path, fmt):
    _private(path)
    try:
        raw = Path(path).read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise ProfileError("a profile file is unreadable") from None
    try:
        return loader.loads(text, fmt), hashlib.sha256(raw).hexdigest()
    except loader.LoadError as e:
        raise ProfileError(f"the loader refuses a profile file: {e}") from None


def _approval_problems(profile, sha, ap):
    """The reasons an approval does not match its profile."""
    bad = []
    if ap["profile_id"] != profile["id"]:
        bad.append("the approval names another profile")
    if ap["profile_sha256"] != sha:
        bad.append("the profile changed since it was approved")
    names = [m["name"] for m in profile["mappings"]]
    if [m["name"] for m in ap["mappings"]] != names:
        bad.append("the approval pins other mappings than the profile names")
    else:
        bad += _stale_mappings(ap)
    if ap["installed_versions"] != profile.get("installed_versions", {}):
        bad.append("the installed versions differ from the approval's")
    if ap["draft"] != "none" and not _SHA.match(ap["draft"]):
        bad.append("the draft is neither none nor a sha256")
    if ap.get("signature") is not None:
        bad.append("a signature is present and the core cannot verify one")
    return bad


def _stale_mappings(ap):
    out = []
    for m in ap["mappings"]:
        try:
            now = mappings.pinned_digest(m["name"])
        except OSError:
            out.append("a mapping the approval pins is not in this core")
            continue
        if now != m["digest"]:
            out.append("a mapping changed since the approval (stale)")
    return out


def load_approved(profile_path, approval_path):
    """The profile and its approval, loaded strictly and matched, or
    ProfileError."""
    profile, sha = _read(profile_path, "secops-profile/1")
    ap, _ = _read(approval_path, "secops-profile-approval/1")
    if profile["data_class"] not in runclass.CLASSES:
        raise ProfileError("the profile's data class is not on the list")
    bad = _approval_problems(profile, sha, ap)
    if bad:
        raise ProfileError("the approval does not hold: " + "; ".join(bad))
    return Approved(profile, sha, tuple((m["name"], m["digest"])
                                        for m in ap["mappings"]), ap)


def load_for_run(name, root=None):
    """<root>/profiles/<name>.yml with <name>.approval.yml; root
    is settings.ROOT when not given. No root, no run."""
    root = root or config.ROOT
    if not root:
        raise ProfileError("no settings.ROOT: cannot find a profile")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(name)):
        raise ProfileError("the profile name is not a plain name")
    d = Path(root) / "profiles"
    return load_approved(d / f"{name}.yml", d / f"{name}.approval.yml")


def sensitive_values(profile):
    """[(path, value, lab_made_reason or None)] for every value under a
    sensitive key."""
    out = []
    lists = [(k, profile.get(k)) for k in SENSITIVE_LISTS]
    lists.append(("source.endpoint", profile["source"].get("endpoint")))
    for key, items in lists:
        for i, it in enumerate(items or []):
            lm = it.get("lab_made")
            out.append((f"{key}[{i}]", it["value"],
                        lm["reason"] if lm else None))
    return out


def _known(value, pseudonyms):
    """Is this exact value (or, for a URL, its host) a real value on the
    map? Exact, case-folded: a value the map only partly covers is not
    covered."""
    real = {r.lower() for r, _ in pseudonyms.strings} | {
        k.lower() for k in pseudonyms.ips}
    v = value.strip().lower()
    host = (urlsplit(v).hostname or "") if "://" in v else ""
    return v in real or (host != "" and host in real)


def sensitive_problems(profile, pseudonyms):
    """Paths of the sensitive values that are neither on the map nor
    marked lab-made with a reason."""
    return [path for path, value, why in sensitive_values(profile)
            if not why and not _known(value, pseudonyms)]


def check_run(approved, pseudonyms, endpoint=None):
    """The run's gate, before any source is opened. `endpoint` is the
    model endpoint's declaration, or None. Today no endpoint is
    local-and-pinned (runclass), so a model is always hosted here and
    every sensitive value must be on the map or lab-made."""
    if not isinstance(approved, Approved):
        raise ProfileError("the run was not given an approved profile")
    why = runclass.refusal(approved.data_class, endpoint)
    if why:
        raise ProfileError(why)
    if not runclass.local_and_pinned(endpoint):
        bad = sensitive_problems(approved.profile, pseudonyms)
        if bad:
            raise ProfileError(
                "the model is hosted and these profile values are not on "
                "the pseudonym map nor marked lab-made: " + ", ".join(bad))
