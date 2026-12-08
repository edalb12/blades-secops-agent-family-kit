#!/usr/bin/env bash
# Install the SecOps-Agent Family from this repository into your home folder.
#
#   bash setup/install.sh [--host NAME] [--skip-venvs] [--skip-browser]
#
# It changes nothing outside your home folder and needs no root. Run
# setup/install-tools.sh (which does need sudo) for the forensic tools.
#
# What it makes:
#   ~/lab/<component>          each component as its own git repository
#   ~/lab/bin                  spend, tree-scan, approve-profile, agent-feed, demo
#   ~/lab/config               the console's and the watcher's configuration
#   ~/lab/wheels               the core's wheel, which every agent installs
#   ~/lab/scratch, ~/cases, ~/hunts, ~/lab/evals, ~/lab/hunt-data
#   ~/.config/<agent>          where each agent's keys go (mode 700)
#   ~/.local/state/secops-agent/profiles   the environment profiles
#   a Python virtual environment for each agent
#
# A folder or file that is already there is left as it is, and said so.
# --host NAME: the monitored Windows host, written into the configuration.
set -euo pipefail
umask 077

HOST="lab-ws1" VENVS=1 BROWSER=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --skip-venvs) VENVS=0; shift ;;
    --skip-browser) BROWSER=0; shift ;;
    *) printf '%s\n' "usage: bash setup/install.sh [--host NAME] [--skip-venvs] [--skip-browser]" >&2
       exit 2 ;;
  esac
done
[[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,62}$ ]] || { echo "the host is a plain host name" >&2; exit 2; }
HOST_LOWER="$(printf '%s' "$HOST" | tr '[:upper:]' '[:lower:]')"

KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
LAB="$HOME/lab"
say() { printf '%s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" != 0 ]] || die "run this as yourself, not as root"
for t in git python3 curl tar; do
  command -v "$t" >/dev/null || die "$t is not installed"
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || die "Python 3.12 or later is needed (python3 is $(python3 -V 2>&1))"
python3 -c 'import venv, ensurepip' 2>/dev/null \
  || die "python3 has no venv module (on Debian and Ubuntu: sudo apt-get install python3-venv)"

# name:source folder in this repository
COMPONENTS="secops-agent-records:records
secops-agent-core:core
dfir-agent:agents/dfir
threathunter-agent:agents/threathunter
detection-agent:agents/detection
triage-agent:agents/triage
incidentlead-agent:agents/incidentlead"
VERSION="$(cat "$KIT/VERSION")"
# The components' commits are 1.0.0's: nothing inside them has changed
# since, so their IDs and every pin that names one stay the same.
REPO_VERSION="1.0.0"
say "SecOps-Agent Family $VERSION"
CORE_VERSION="$(python3 - "$KIT/core/pyproject.toml" <<'PY'
import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])
PY
)"

say "== folders"
mkdir -p "$LAB" "$LAB/bin" "$LAB/config" "$LAB/wheels" "$LAB/scratch" "$LAB/evals" \
  "$LAB/hunt-data/evidence" "$LAB/incidentlead/exports" "$LAB/demo-runs" \
  "$HOME/cases" "$HOME/hunts" "$HOME/.local/state/secops-agent/profiles"
for d in dfir-agent threathunter detection-agent incidentlead-agent triage-agent secops-agent; do
  mkdir -p "$HOME/.config/$d"
  chmod 700 "$HOME/.config/$d"
done
chmod 700 "$HOME/.local/state/secops-agent" "$HOME/.local/state/secops-agent/profiles"

# Each component becomes a repository of one commit. The commit is made
# the same way on every machine (fixed author, date and message), so its
# ID is the one setup/commits.json records and the agents' pins name.
# kgit is git with nothing from your own or the system's git configuration:
# a signing key, a hook or a template there would change the commit.
kgit() {
  HOME=/nonexistent XDG_CONFIG_HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 \
  GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 git "$@"
}
make_repo() {   # NAME SOURCE
  local name="$1" src="$KIT/$2" dst="$LAB/$1" want got
  if [[ -e "$dst" ]]; then
    say "$name: $dst is already there, left as it is"
    return
  fi
  cp -a "$src" "$dst"
  find "$dst" -name '__pycache__' -type d -prune -exec rm -rf {} +
  kgit -C "$dst" init -q -b main
  kgit -C "$dst" config core.autocrlf false
  kgit -C "$dst" config core.fileMode true
  kgit -C "$dst" config user.name "SecOps-Agent Family"
  kgit -C "$dst" config user.email "kit@secops-agent-family.invalid"
  printf '%s\n' '__pycache__/' '*.egg-info/' 'build/' '.venv/' > "$dst/.git/info/exclude"
  kgit -C "$dst" add -A
  GIT_AUTHOR_NAME="SecOps-Agent Family" GIT_AUTHOR_EMAIL="kit@secops-agent-family.invalid" \
  GIT_AUTHOR_DATE="2026-12-08T00:00:00+0000" \
  GIT_COMMITTER_NAME="SecOps-Agent Family" GIT_COMMITTER_EMAIL="kit@secops-agent-family.invalid" \
  GIT_COMMITTER_DATE="2026-12-08T00:00:00+0000" \
    kgit -C "$dst" -c commit.gpgsign=false -c core.hooksPath=/dev/null \
      commit -q -m "SecOps-Agent Family $REPO_VERSION: $name"
  got="$(kgit -C "$dst" rev-parse HEAD)"
  want="$(python3 - "$KIT/setup/commits.json" "$name" <<'PY'
import json, sys
print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))
PY
)"
  if [[ "$got" == "$want" ]]; then
    say "$name: $dst, commit ${got:0:12}"
  else
    say "$name: $dst, commit ${got:0:12} (NOTE: setup/commits.json records ${want:0:12}."
    say "  The files differ from the release's, or git wrote them differently. The agents"
    say "  still run; pins that name a commit will not match it.)"
  fi
}
say "== repositories under $LAB"
while IFS=: read -r name src; do
  make_repo "$name" "$src"
done <<< "$COMPONENTS"
if ! kgit -C "$LAB/secops-agent-core" rev-parse -q --verify "refs/tags/v$CORE_VERSION" >/dev/null; then
  kgit -C "$LAB/secops-agent-core" tag "v$CORE_VERSION"
fi
say "secops-agent-core: tag v$CORE_VERSION (DFIR's sweep reads the scanner from it)"

say "== tools in $LAB/bin"
for t in spend tree-scan agent-feed approve_profile.py; do
  install -m 755 "$KIT/tools/$t" "$LAB/bin/$t"
done
printf '%s\n' '#!/bin/sh' \
  'exec "$HOME/lab/dfir-agent/.venv/bin/python3" "$HOME/lab/bin/approve_profile.py" "$@"' \
  > "$LAB/bin/approve-profile"
chmod 755 "$LAB/bin/approve-profile"

venv() {   # FOLDER
  [[ -x "$1/bin/python3" ]] || python3 -m venv "$1"
  "$1/bin/python3" -m pip install -q --upgrade pip
}
if [[ "$VENVS" == 1 ]]; then
  say "== the core's wheel (each environment installs this file itself, so it"
  say "   can tell its core is the pinned one)"
  venv "$LAB/wheels/.build"
  "$LAB/wheels/.build/bin/python3" -m pip wheel -qq --no-deps -w "$LAB/wheels" \
    "$LAB/secops-agent-core"
  WHEEL="$(ls "$LAB/wheels"/secops_agent_core-*.whl | tail -1)"
  say "$WHEEL"

  say "== DFIR-Agent's environment (the forensic libraries take a while)"
  D="$LAB/dfir-agent"
  venv "$D/.venv"
  "$D/.venv/bin/python3" -m pip install -q "$WHEEL"
  "$D/.venv/bin/python3" -m pip install -q -r "$D/agent/requirements.txt"
  "$D/.venv/bin/python3" -m pip install -q --find-links "$LAB/wheels" -r "$D/agent/requirements-core.txt"
  "$D/.venv/bin/python3" -m pip install -q --require-hashes -r "$D/agent/requirements-sweep.txt"
  (cd "$D" && "$D/.venv/bin/python3" -m pip install -qq --no-deps --no-build-isolation -e .)

  say "== ThreatHunter-Agent's environment"
  T="$HOME/.venvs/threathunter"
  mkdir -p "$HOME/.venvs"
  venv "$T"
  "$T/bin/python3" -m pip install -q "$WHEEL"
  "$T/bin/python3" -m pip install -q -r "$LAB/threathunter-agent/requirements.txt"
  "$T/bin/python3" -m pip install -q --find-links "$LAB/wheels" \
    -r "$LAB/threathunter-agent/requirements-core.txt"

  say "== Detection-Agent's environment"
  venv "$LAB/detection-agent/.venv"
  "$LAB/detection-agent/.venv/bin/python3" -m pip install -q "$WHEEL"
  "$LAB/detection-agent/.venv/bin/python3" -m pip install -qq --find-links "$LAB/wheels" \
    -e "$LAB/detection-agent"

  say "== Triage-Agent's environment"
  venv "$LAB/triage-agent/.venv"
  "$LAB/triage-agent/.venv/bin/python3" -m pip install -q "$WHEEL"
  "$LAB/triage-agent/.venv/bin/python3" -m pip install -qq --find-links "$LAB/wheels" \
    -e "$LAB/triage-agent"

  say "== IncidentLead-Agent's environment"
  I="$LAB/incidentlead-agent"
  venv "$I/.venv"
  "$I/.venv/bin/python3" -m pip install -q "$WHEEL"
  "$I/.venv/bin/python3" -m pip install -qq --find-links "$LAB/wheels" -e "$I"
  "$I/.venv/bin/python3" -m pip install -q --only-binary :all: --require-hashes \
    -r "$I/requirements/pir.txt"
fi

CHROMIUM=""
find_browser() {
  local roots=("$HOME/.cache/ms-playwright")
  [[ -n "${PLAYWRIGHT_BROWSERS_PATH:-}" ]] && roots+=("$PLAYWRIGHT_BROWSERS_PATH")
  { find "${roots[@]}" -type f \
      \( -name chrome-headless-shell -o -name headless_shell \) 2>/dev/null || true; } \
    | sort | tail -1
}
if [[ "$BROWSER" == 1 && "$VENVS" == 1 ]]; then
  say "== the report writer's headless browser"
  CHROMIUM="$(find_browser)"
  if [[ -z "$CHROMIUM" ]]; then
    { "$LAB/incidentlead-agent/.venv/bin/python3" -m pip install -q playwright \
        && "$LAB/incidentlead-agent/.venv/bin/python3" -m playwright install chromium-headless-shell; } \
      || say "NOTE: the browser did not install; see INSTALL.md"
    CHROMIUM="$(find_browser)"
  fi
  [[ -n "$CHROMIUM" ]] && say "$CHROMIUM"
fi
[[ -n "$CHROMIUM" ]] || CHROMIUM="$HOME/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell"

say "== configuration"
place() {   # SOURCE DEST MODE
  if [[ -e "$2" ]]; then
    say "$2 is already there, left as it is"
  else
    sed -e "s|@CHROMIUM@|$CHROMIUM|g" -e "s|\"host\": \"lab-ws1\"|\"host\": \"$HOST_LOWER\"|" "$1" > "$2"
    chmod "$3" "$2"
    say "$2"
  fi
}
for f in watch-live.json intake-live.json hops-live.json commands.json; do
  place "$KIT/examples/config/$f" "$LAB/config/$f" 600
done
# 1.0.0 kept these two files in ~/.config/secops-agent, a folder the value
# scan reads as key files, so every setting in them became a value that no
# report may show. They live in ~/lab/config now; an old one is moved.
for f in kit.env spend.json; do
  old="$HOME/.config/secops-agent/$f"
  if [[ -f "$old" ]]; then
    if [[ -e "$LAB/config/$f" ]]; then
      mv "$old" "$LAB/config/$f.from-1.0.0"
      say "$old moved to $LAB/config/$f.from-1.0.0 ($LAB/config/$f is already there)"
    else
      mv "$old" "$LAB/config/$f"
      say "$old moved to $LAB/config/$f"
    fi
  fi
done
place "$KIT/examples/kit.env" "$LAB/config/kit.env" 600
place "$KIT/examples/backtest-exclude.tsv" "$LAB/evals/backtest-exclude.tsv" 600
for p in lab-elastic lab-alerts; do
  place "$KIT/examples/profiles/$p.yml" "$HOME/.local/state/secops-agent/profiles/$p.yml" 600
done
place "$KIT/examples/pseudonyms.example.json" "$HOME/.config/dfir-agent/pseudonyms.json" 600
REG="$LAB/threathunter-agent/tests/cases/windows.yaml"
if grep -q 'hosts: \[lab-ws1\]' "$REG" 2>/dev/null && [[ "$HOST_LOWER" != lab-ws1 ]]; then
  sed -i "s|hosts: \[lab-ws1\]|hosts: [$HOST_LOWER]|" "$REG"
  kgit -C "$LAB/threathunter-agent" -c commit.gpgsign=false -c core.hooksPath=/dev/null \
    commit -q -am "the monitored host"
  say "$REG names $HOST_LOWER"
fi

say "== the demo command"
DEMO="$LAB/bin/demo"
cat > "$DEMO" <<EOF
#!/bin/sh
[ -f "\$HOME/lab/config/kit.env" ] && . "\$HOME/lab/config/kit.env"
DEMO_COMMANDS="\${DEMO_COMMANDS:-\$HOME/lab/config/commands.json}"; export DEMO_COMMANDS
exec "\$HOME/lab/incidentlead-agent/.venv/bin/python3" -E -s \\
  "\$HOME/lab/incidentlead-agent/demo/console/democtl.py" "\$@"
EOF
chmod 755 "$DEMO"
say "$DEMO"

command -v ip >/dev/null || {
  say ""
  say "NOTE: the ip command is not installed. The console needs it:"
  say "  sudo apt-get install iproute2"
}

cat <<EOF

Installed. Next, in this order (INSTALL.md has each step in full):
  1. sudo bash $KIT/setup/install-tools.sh
  2. put $LAB/bin on your PATH
  3. bash $LAB/detection-agent/demo/operator-setup.sh        (Elastic keys, the rule)
  4. edit and approve the profiles:  approve-profile lab-elastic --by "your name"
  5. edit ~/.config/dfir-agent/pseudonyms.json                (the never-send list)
  6. put your model key in ~/.openrouter-key (mode 600)
  7. demo check --track live
EOF
