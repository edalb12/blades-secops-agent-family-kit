#!/usr/bin/env bash
# The forensic tools DFIR-Agent and ThreatHunter-Agent call, at the versions
# they were built and scored on. Needs sudo. Debian or Ubuntu, x86_64.
#
#   sudo bash setup/install-tools.sh
#
#   /usr/local/bin/chainsaw            Chainsaw, the EVTX hunter
#   /opt/chainsaw                      its mappings, with the JSONL copies
#   /opt/sigma                         the public Sigma rules, at one commit
#   /opt/attack/enterprise-attack.json MITRE ATT&CK Enterprise, one version
#   tshark, suricata                   packet captures, with the ET Open rules
#   pandoc, libreoffice-writer         Word and PDF copies of DFIR's reports
#   p7zip-full, unzip, zstd            archives inside evidence
#   build-essential, python3-dev       to build the Outlook reader (libpff)
set -euo pipefail

CHAINSAW_TAG=${CHAINSAW_TAG:-v2.17.1}
CHAINSAW_SHA256=${CHAINSAW_SHA256:-fc25f1eafbbff3e858d8dfba508d5e227bb56ef4dccc4d5cd0bbd6e49798cb4f}
CHAINSAW_REF=${CHAINSAW_REF:-b746255}
SIGMA_REF=${SIGMA_REF:-05d1031}
# ATT&CK 20.0 as the agents pin it. Upstream changed the 20.0 file in place
# after its release, so it is fetched at the commit that holds the pinned bytes.
ATTACK_VER=${ATTACK_VER:-20.0}
ATTACK_REF=${ATTACK_REF:-20664a889568dce884a1dac0ec7b12ae3a199f51}
ATTACK_SHA256=${ATTACK_SHA256:-81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

[[ "$(id -u)" == 0 ]] || { echo "run this with sudo" >&2; exit 1; }

echo "[*] packages"
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  git curl unzip pandoc libreoffice-writer p7zip-full tshark suricata zstd \
  build-essential python3-dev python3-venv >/dev/null

clone_at() {
  rm -rf "$2"
  git clone -q --filter=blob:none --no-checkout "$1" "$2"
  git -C "$2" checkout -q "$3"
}

echo "[*] Chainsaw $CHAINSAW_TAG"
curl -fsSL -o "$TMP/chainsaw.tar.gz" \
  "https://github.com/WithSecureLabs/chainsaw/releases/download/$CHAINSAW_TAG/chainsaw_x86_64-unknown-linux-gnu.tar.gz"
echo "$CHAINSAW_SHA256  $TMP/chainsaw.tar.gz" | sha256sum -c - >/dev/null \
  || { echo "the Chainsaw archive's sha256 is not the pinned one" >&2; exit 1; }
tar -xzf "$TMP/chainsaw.tar.gz" -C "$TMP"
install -m 755 "$(find "$TMP" -type f -name chainsaw | head -1)" /usr/local/bin/chainsaw

echo "[*] Chainsaw mappings $CHAINSAW_REF, Sigma $SIGMA_REF"
clone_at https://github.com/WithSecureLabs/chainsaw /opt/chainsaw "$CHAINSAW_REF"
clone_at https://github.com/SigmaHQ/sigma /opt/sigma "$SIGMA_REF"
python3 "$HERE/agents/dfir/setup/chainsaw_jsonl.py" /opt/chainsaw

echo "[*] MITRE ATT&CK Enterprise $ATTACK_VER"
BASE=https://raw.githubusercontent.com/mitre-attack/attack-stix-data/$ATTACK_REF/enterprise-attack
mkdir -p /opt/attack
curl -fsSL -o "$TMP/attack.json" "$BASE/enterprise-attack-$ATTACK_VER.json"
echo "$ATTACK_SHA256  $TMP/attack.json" | sha256sum -c - >/dev/null \
  || { echo "the ATT&CK bundle's sha256 is not the pinned one" >&2; exit 1; }
install -m 644 "$TMP/attack.json" /opt/attack/enterprise-attack.json

echo "[*] Suricata ET Open rules (not pinned: they change daily)"
PYTHONWARNINGS=ignore suricata-update -q \
  || echo "    suricata-update did not finish; captures are still read with tshark"

echo "[*] check"
chainsaw --version
tshark --version | head -1
suricata -V
sha256sum /opt/attack/enterprise-attack.json
echo "[+] done"
