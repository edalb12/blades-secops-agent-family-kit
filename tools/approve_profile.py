#!/usr/bin/env python3
"""Approve an environment profile: write its approval beside it.

  approve-profile NAME --by "YOUR NAME" [--root DIR]

Run it with a Python that has secops-agent-core installed (any agent's
venv). It reads DIR/profiles/NAME.yml (default DIR:
~/.local/state/secops-agent), shows what the profile says, and writes
NAME.approval.yml (mode 600): the profile's sha256, the digest of each
mapping it names, and its installed versions. An agent runs only on a
profile whose approval still matches: change the profile, a mapping or a
version, and it must be approved again.

Approving is your statement that the profile is right: above all its data
class. A profile of class `real` is refused by every agent as shipped.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from secops_agent_core import loader, mappings, runclass


def core_commit():
    repo = Path(os.environ.get("SECOPS_CORE_REPO") or Path.home() / "lab" / "secops-agent-core")
    try:
        r = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                           text=True, check=False)
    except OSError:
        return "0000000"
    out = r.stdout.strip()
    return out if r.returncode == 0 and len(out) == 40 else "0000000"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("name")
    ap.add_argument("--by", required=True, help="who approves it")
    ap.add_argument("--root", default=str(Path.home() / ".local" / "state" / "secops-agent"))
    a = ap.parse_args(argv)
    d = Path(a.root).expanduser() / "profiles"
    pp, ap_path = d / f"{a.name}.yml", d / f"{a.name}.approval.yml"
    try:
        raw = pp.read_bytes()
    except OSError:
        sys.exit(f"no profile at {pp}")
    try:
        prof = loader.loads(raw.decode("utf-8"), "secops-profile/1")
    except (loader.LoadError, UnicodeDecodeError) as x:
        sys.exit(f"the profile is refused: {x}")
    if prof["data_class"] not in runclass.CLASSES:
        sys.exit("the profile's data class is not on the list")
    maps = []
    for m in prof["mappings"]:
        try:
            maps.append({"name": m["name"], "digest": mappings.pinned_digest(m["name"])})
        except OSError:
            sys.exit(f"this core has no mapping named {m['name']}")
    print(f"profile     {prof['id']}  ({pp})")
    print(f"data class  {prof['data_class']}")
    print(f"source      {prof['source']['kind']}, index {prof['source']['scope']['index']}")
    print(f"mappings    {', '.join(m['name'] for m in maps)}")
    print(f"versions    {prof.get('installed_versions', {})}")
    if prof["data_class"] == "real":
        print("NOTE: class `real` is refused by every agent as shipped (no model endpoint "
              "can be shown to be local and pinned).")
    approval = {
        "format": "secops-profile-approval/1", "profile_id": prof["id"],
        "profile_sha256": hashlib.sha256(raw).hexdigest(), "mappings": maps,
        "installed_versions": prof.get("installed_versions", {}),
        "draft": "none", "draft_reason": "none", "core_commit": core_commit(),
        "ruling": f"approved by {a.by} on "
                  f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "signature": None}
    os.chmod(pp, 0o600)
    fd = os.open(ap_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(approval, f, indent=1)
        f.write("\n")
    os.chmod(ap_path, 0o600)
    print(f"approved    {ap_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
