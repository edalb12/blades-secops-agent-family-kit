#!/usr/bin/env bash
# Elastic and Kibana setup for the SecOps-Agent Family.
#
#   bash demo/operator-setup.sh [--replay]
#
# Run it yourself, with your own Elastic user. In this order, stopping at
# the first failure, it:
#   1. asks for your Elastic user and password (the password is not shown),
#      the Elastic and Kibana URLs and the CA certificate;
#   2. makes key 2, the watcher's reader (read only: the alerts index and
#      demo-replay-*), and key 3, the agents' reader (read only: logs-* and
#      the alerts index);
#   3. imports the live rule (demo/kibana-rule-live.ndjson; left as it is if
#      there) and makes the data view secops-demo-logs on logs-*;
#   4. writes each key to the file its agent reads (mode 600, folder 700)
#      and the Kibana URL for the console's links;
#   5. checks every key with _has_privileges: PASS or FAIL per right.
# With --replay it also makes key 1, the replay writer (demo-replay-* only),
# imports the replay rule and makes the data view secops-demo-replay.
#
# It prints names, key IDs, file paths, the rule's ID and state, and the
# check lines. Never a password, a key's value or a header: curl reads them
# from its config on stdin or from a file in a private folder. Elastic and
# Kibana must answer on https with a certificate the CA file verifies. Run
# again, it makes no second key. It never deletes a key.
set -euo pipefail
umask 077

REPLAY=0
for arg in "$@"; do
  case "$arg" in
    --replay) REPLAY=1 ;;
    *) printf '%s\n' "usage: bash demo/operator-setup.sh [--replay]" >&2; exit 2 ;;
  esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULE_FILE="$HERE/kibana-rule.ndjson"
LIVE_RULE_FILE="$HERE/kibana-rule-live.ndjson"
LIVE_RULE_ID="3cd9b07d-98bd-590c-bf05-f1ba09920415"
RULE_ID="d45fe660-df30-5507-8062-d3f6661d019d"
RULE_PATCH='{"rule_id": "d45fe660-df30-5507-8062-d3f6661d019d", "timestamp_override": "event.ingested"}'
DV_ID="secops-demo-replay"
DV_BODY='{"data_view": {"id": "secops-demo-replay", "title": "demo-replay-*",
 "name": "SecOps replay", "timeFieldName": "@timestamp"}}'
LOGS_DV_ID="secops-demo-logs"
LOGS_DV_BODY='{"data_view": {"id": "secops-demo-logs", "title": "logs-*",
 "name": "SecOps logs", "timeFieldName": "@timestamp"}}'

KEY1_NAME="demo-replay-writer"
KEY1_FILE="$HOME/.config/detection-agent/elastic-write.env"
KEY2_NAME="demo-alerts-reader"
KEY2_FILE="$HOME/.config/incidentlead-agent/elastic-read.env"
KIBANA_FILE="$HOME/.config/incidentlead-agent/kibana.env"
DEFAULT_CA="$HOME/.config/dfir-agent/elastic-ca.crt"

KEY1_BODY='{"name": "demo-replay-writer",
 "role_descriptors": {"demo_replay_writer": {"cluster": [], "indices": [
  {"names": ["demo-replay-*"],
   "privileges": ["create_index", "write", "delete_index", "read", "view_index_metadata"]}]}},
 "metadata": {"purpose": "SecOps-Agent Family: the replay writer"}}'
KEY2_BODY='{"name": "demo-alerts-reader",
 "role_descriptors": {"demo_alerts_reader": {"cluster": [], "indices": [
  {"names": [".alerts-security.alerts-*", "demo-replay-*"],
   "privileges": ["read", "view_index_metadata"]}]}},
 "metadata": {"purpose": "SecOps-Agent Family: the watcher, read only"}}'

KEY1_CHECKS="demo-replay-x:create_index:true demo-replay-x:create_doc:true
 demo-replay-x:write:true demo-replay-x:delete_index:true demo-replay-x:read:true
 demo-replay-x:view_index_metadata:true
 logs-x:write:false logs-x:create_doc:false logs-x:create_index:false
 logs-x:delete_index:false logs-x:read:false
 .alerts-security.alerts-default:write:false .alerts-security.alerts-default:read:false
 cluster:all:false cluster:monitor:false cluster:manage:false cluster:manage_security:false"
KEY2_CHECKS=".alerts-security.alerts-default:read:true demo-replay-x:read:true
 .alerts-security.alerts-default:write:false .alerts-security.alerts-default:create_doc:false
 .alerts-security.alerts-default:delete_index:false .alerts-security.alerts-default:manage:false
 demo-replay-x:write:false demo-replay-x:create_doc:false demo-replay-x:create_index:false
 demo-replay-x:delete_index:false logs-x:write:false logs-x:read:false
 cluster:all:false cluster:monitor:false cluster:manage:false cluster:manage_security:false"

KEY3_NAME="secops-agents-reader"
KEY3_FILE="$HOME/.config/dfir-agent/elastic.env"
KEY3_COPY="$HOME/.config/detection-agent/elastic.env"
KEY3_BODY='{"name": "secops-agents-reader",
 "role_descriptors": {"secops_agents_reader": {"cluster": [], "indices": [
  {"names": ["logs-*", ".alerts-security.alerts-*"],
   "privileges": ["read", "view_index_metadata"]}]}},
 "metadata": {"purpose": "SecOps-Agent Family: the agents, read only"}}'
KEY3_CHECKS="logs-x:read:true .alerts-security.alerts-default:read:true
 logs-x:write:false logs-x:index:false logs-x:delete:false logs-x:manage:false
 .alerts-security.alerts-default:write:false demo-replay-x:write:false
 cluster:all:false cluster:monitor:false cluster:manage:false cluster:manage_security:false"

WORK="$(mktemp -d "${TMPDIR:-/dev/shm}/operator-setup.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

cat > "$WORK/h.py" <<'PY'
import base64, json, os, sys
cmd, a = sys.argv[1], sys.argv[2:]

def load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)

def private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)

def spec(items):
    for s in items:
        ix, p, want = s.rsplit(":", 2)
        yield ix, p, want == "true"

if cmd == "find":
    try:
        keys = load(a[0]).get("api_keys") or []
    except (OSError, ValueError):
        keys = []
    live = [k["id"] for k in keys if not k.get("invalidated")]
    print(live[0] if live else "")
elif cmd == "id":
    print(load(a[0])["id"])
elif cmd == "write-env":
    d = load(a[0])
    enc = d.get("encoded") or base64.b64encode(f"{d['id']}:{d['api_key']}".encode()).decode()
    private(a[3], f"ELASTIC_URL={a[1]}\nELASTIC_API_KEY={enc}\nELASTIC_CA={a[2]}\n")
elif cmd == "key-config":
    vals = dict(l.split("=", 1) for l in open(a[0], encoding="utf-8").read().splitlines()
                if "=" in l)
    private(a[1], 'header = "Authorization: ApiKey %s"\n' % vals["ELASTIC_API_KEY"].strip())
elif cmd == "check-body":
    cl = [p for ix, p, _ in spec(a[1:]) if ix == "cluster"]
    by = {}
    for ix, p, _ in spec(a[1:]):
        if ix != "cluster":
            by.setdefault(ix, []).append(p)
    private(a[0], json.dumps({"cluster": cl, "index": [
        {"names": [ix], "privileges": ps} for ix, ps in by.items()]}))
elif cmd == "check":
    r, label, bad = load(a[0]), a[1], 0
    for ix, p, want in spec(a[2:]):
        got = (r.get("cluster", {}) if ix == "cluster" else r.get("index", {}).get(ix, {})).get(p)
        ok = bool(got) == want
        bad += not ok
        where = "the cluster" if ix == "cluster" else ix.replace("-x", "-*").replace(
            "-default", "-*")
        print(f"{'PASS' if ok else 'FAIL'} {label}: {p} on {where} "
              f"{'allowed' if want else 'refused'}{'' if ok else ' (it is not)'}")
    sys.exit(1 if bad else 0)
elif cmd == "import":
    d, rid = load(a[0]), a[1]
    errs = [e for e in d.get("errors", []) if e.get("rule_id") == rid]
    if d.get("success_count", 0) >= 1 and not errs:
        print("imported")
    elif errs and (errs[0].get("error") or {}).get("status_code") == 409:
        print("already there, left as it is")
    else:
        print("failed")
elif cmd == "kibana-env":
    path, url = a[0], a[1]
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines(keepends=True)
    except FileNotFoundError:
        lines = []
    new, at = f"KIBANA_URL={url}\n", None
    for i, ln in enumerate(lines):
        if ln.partition("=")[0].strip() == "KIBANA_URL":
            at = i
            break
    kept = [ln.partition("=")[0].strip() for i, ln in enumerate(lines)
            if i != at and "=" in ln and not ln.lstrip().startswith("#")]
    if at is not None and lines[at].rstrip("\r\n") == new.rstrip("\n"):
        print(f"already in {path}, left as it is")
        sys.exit(0)
    if at is None:
        lines.insert(0, new)
    else:
        lines[at] = new
    if not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    tmp = path + ".new"
    private(tmp, "".join(lines))
    os.replace(tmp, path)
    print(f"written to {path}; its line KIBANA_URL {'added' if at is None else 'replaced'}"
          + (f"; kept as they were: {', '.join(kept)}" if kept else ""))
elif cmd == "rule-override":
    print(load(a[0]).get("timestamp_override") or "")
elif cmd == "rule-state":
    d = load(a[0])
    print(f"{'enabled' if d.get('enabled') else 'disabled'}, Kibana id {d.get('id')}")
PY
py() { python3 -I "$WORK/h.py" "$@"; }

read -r -p "Elastic user: " ES_USER
read -r -s -p "Elastic password (not shown): " ES_PASS
printf '\n' >&2
ask_url() {
  local v hp host port
  while :; do
    read -r -p "$2 URL (https://name:$3): " v || die "no $2 URL given. Nothing was changed."
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    while [[ "$v" == */ ]]; do v="${v%/}"; done
    if [[ -z "$v" ]]; then
      printf '%s\n' "No $2 URL given. It is https://name:$3." >&2
      continue
    fi
    if [[ "$v" != *://* ]]; then
      printf '%s\n' "That URL has no https:// at the start. Give it whole: https://$v" >&2
      continue
    fi
    if [[ "$v" == http://* ]]; then
      printf -v "$1" '%s' "$v"
      return
    fi
    hp="${v#https://}"
    if [[ "$v" != https://* || ! "$hp" =~ ^[A-Za-z0-9.:-]{1,100}$ ]]; then
      printf '%s\n' "The $2 URL is https://name:$3: https://, the name and the port, \
nothing after the port." >&2
      continue
    fi
    host="${hp%:*}" port="${hp##*:}"
    if [[ "$hp" == *:* && "$port" == "$5" ]]; then
      printf '%s\n' "That is $4's port ($5); the $2 URL is https://$host:$3." >&2
      continue
    fi
    printf -v "$1" '%s' "$v"
    return
  done
}
ask_url ES_URL Elastic 9200 Kibana 5601
printf '%s\n' "The certificate is for Kibana's name, so give the name, not the IP." >&2
ask_url KB_URL Kibana 5601 Elastic 9200
read -r -p "CA certificate for Elastic [$DEFAULT_CA]: " ES_CA
read -r -p "CA certificate for Kibana [same]: " KB_CA
ES_CA="${ES_CA:-$DEFAULT_CA}"
KB_CA="${KB_CA:-$ES_CA}"
URL_RE='^https://[A-Za-z0-9.:-]{1,100}$'
[[ -n "$ES_USER" && -n "$ES_PASS" ]] || die "the user and password are needed"
[[ "$ES_URL" =~ $URL_RE ]] || die "Elastic must be reached over https (https://host[:port]), \
with a certificate the CA file verifies. Nothing was changed."
[[ "$KB_URL" =~ $URL_RE ]] || die "Kibana must be reached over https (https://host[:port]), \
with a certificate the CA file verifies. Nothing was changed. If Kibana is plain \
http, import demo/kibana-rule-live.ndjson in Kibana yourself (Security, Rules, Import)."
[[ -f "$ES_CA" ]] || die "no CA certificate at $ES_CA"
[[ -f "$KB_CA" ]] || die "no CA certificate at $KB_CA"
ES_CA="$(realpath "$ES_CA")"
KB_CA="$(realpath "$KB_CA")"
if [[ "$REPLAY" == 1 ]]; then
  [[ -f "$RULE_FILE" ]] || die "no rule file at $RULE_FILE"
fi
[[ -f "$LIVE_RULE_FILE" ]] || die "no rule file at $LIVE_RULE_FILE"

basic_config() {
  local u="${ES_USER//\\/\\\\}" p="${ES_PASS//\\/\\\\}"
  u="${u//\"/\\\"}"
  p="${p//\"/\\\"}"
  printf 'user = "%s:%s"\n' "$u" "$p"
}
as_user() {
  local args=(-sS -o "$3" -w '%{http_code}' -X "$1" -H 'Content-Type: application/json')
  [[ $# -ge 4 ]] && args+=(--data-binary "@$4")
  basic_config | curl -K - --cacert "$ES_CA" "${args[@]}" "$2"
}

ensure_key() {
  local name="$1" body="$2" file="$3" label="$4" code id
  code="$(as_user GET "$ES_URL/_security/api_key?name=$name&owner=true" \
    "$WORK/find.json")" || die "could not reach Elastic at $ES_URL"
  [[ "$code" == 200 || "$code" == 404 ]] || die "listing API keys answered HTTP $code"
  id="$( [[ "$code" == 200 ]] && py find "$WORK/find.json" || true)"
  if [[ -n "$id" ]]; then
    [[ -f "$file" ]] || die "$label $name exists (ID $id) but its file $file is missing. \
Its value cannot be shown again. Remove the key in Kibana (Stack Management, API keys), \
then run this again."
    say "$label $name exists (ID $id). Its file $file is in place. Not changed."
    return
  fi
  printf '%s' "$body" > "$WORK/body.json"
  code="$(as_user POST "$ES_URL/_security/api_key" "$WORK/key.json" "$WORK/body.json")" \
    || die "could not reach Elastic at $ES_URL"
  [[ "$code" == 200 ]] || die "making $label answered HTTP $code"
  mkdir -p "$(dirname "$file")"
  chmod 700 "$(dirname "$file")"
  py write-env "$WORK/key.json" "$ES_URL" "$ES_CA" "$file"
  id="$(py id "$WORK/key.json")"
  rm -f "$WORK/key.json"
  say "$label $name made (ID $id). Written to $file (mode 600)."
}

if [[ "$REPLAY" == 1 ]]; then
  ensure_key "$KEY1_NAME" "$KEY1_BODY" "$KEY1_FILE" "Key 1"
fi
ensure_key "$KEY2_NAME" "$KEY2_BODY" "$KEY2_FILE" "Key 2"
ensure_key "$KEY3_NAME" "$KEY3_BODY" "$KEY3_FILE" "Key 3"
if [[ ! -f "$KEY3_COPY" ]]; then
  mkdir -p "$(dirname "$KEY3_COPY")"
  chmod 700 "$(dirname "$KEY3_COPY")"
  cp "$KEY3_FILE" "$KEY3_COPY"
  chmod 600 "$KEY3_COPY"
  say "Key 3 also written to $KEY3_COPY (mode 600)."
fi

if [[ "$REPLAY" == 1 ]]; then
code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/import.json" \
  -w '%{http_code}' -H 'kbn-xsrf: true' -F "file=@$RULE_FILE" \
  "$KB_URL/api/detection_engine/rules/_import")" || die "could not reach Kibana at $KB_URL \
over https with the CA file given. The keys above are made and stay. Import \
the rule file in Kibana yourself (Security, Rules, Import), or run this again."
[[ "$code" == 200 ]] || die "Kibana's rule import answered HTTP $code"
state="$(py import "$WORK/import.json" "$RULE_ID")"
[[ "$state" != failed ]] || die "Kibana did not import rule $RULE_ID"
code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/rule.json" \
  -w '%{http_code}' "$KB_URL/api/detection_engine/rules?rule_id=$RULE_ID")" \
  || die "could not reach Kibana at $KB_URL"
[[ "$code" == 200 ]] || die "reading rule $RULE_ID answered HTTP $code"
say "Rule $RULE_ID: $state; $(py rule-state "$WORK/rule.json")."
if [[ "$(py rule-override "$WORK/rule.json")" == "event.ingested" ]]; then
  [[ "$state" == imported ]] \
    || say "Rule $RULE_ID: up to date (timestamp_override event.ingested)."
else
  printf '%s' "$RULE_PATCH" > "$WORK/patch.json"
  code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/patched.json" \
    -w '%{http_code}' -X PATCH -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    --data-binary "@$WORK/patch.json" "$KB_URL/api/detection_engine/rules")" \
    || die "could not reach Kibana at $KB_URL"
  [[ "$code" == 200 ]] || die "updating rule $RULE_ID answered HTTP $code"
  say "Rule $RULE_ID: updated with $RULE_PATCH."
fi
fi

code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/import-live.json" \
  -w '%{http_code}' -H 'kbn-xsrf: true' -F "file=@$LIVE_RULE_FILE" \
  "$KB_URL/api/detection_engine/rules/_import")" || die "could not reach Kibana at $KB_URL"
[[ "$code" == 200 ]] || die "Kibana's import of the live rule answered HTTP $code"
state="$(py import "$WORK/import-live.json" "$LIVE_RULE_ID")"
[[ "$state" != failed ]] || die "Kibana did not import rule $LIVE_RULE_ID"
code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/rule-live.json" \
  -w '%{http_code}' "$KB_URL/api/detection_engine/rules?rule_id=$LIVE_RULE_ID")" \
  || die "could not reach Kibana at $KB_URL"
[[ "$code" == 200 ]] || die "reading rule $LIVE_RULE_ID answered HTTP $code"
say "Live rule $LIVE_RULE_ID: $state; $(py rule-state "$WORK/rule-live.json")."

ensure_view() {
  local id="$1" title="$2" body="$3" code
  code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/dv.json" \
    -w '%{http_code}' "$KB_URL/api/data_views/data_view/$id")" \
    || die "could not reach Kibana at $KB_URL"
  if [[ "$code" == 200 ]]; then
    say "Data view $id on $title: already there, left as it is."
  elif [[ "$code" == 404 ]]; then
    printf '%s' "$body" > "$WORK/dv-body.json"
    code="$(basic_config | curl -K - --cacert "$KB_CA" -sS -o "$WORK/dv.json" \
      -w '%{http_code}' -X POST -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
      --data-binary "@$WORK/dv-body.json" "$KB_URL/api/data_views/data_view")" \
      || die "could not reach Kibana at $KB_URL"
    [[ "$code" == 200 ]] || die "making data view $id answered HTTP $code"
    say "Data view $id on $title: made."
  else
    die "reading data view $id answered HTTP $code"
  fi
}
if [[ "$REPLAY" == 1 ]]; then
  ensure_view "$DV_ID" "demo-replay-*" "$DV_BODY"
fi
ensure_view "$LOGS_DV_ID" "logs-*" "$LOGS_DV_BODY"

mkdir -p "$(dirname "$KIBANA_FILE")"
chmod 700 "$(dirname "$KIBANA_FILE")"
kb_state="$(py kibana-env "$KIBANA_FILE" "$KB_URL")"
say "Kibana URL: $KB_URL ($kb_state)."

check_key() {
  local code
  py key-config "$1" "$WORK/key.cfg"
  # shellcheck disable=SC2086
  py check-body "$WORK/check.json" $3
  code="$(curl -K "$WORK/key.cfg" --cacert "$ES_CA" -sS -o "$WORK/priv.json" \
    -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-binary "@$WORK/check.json" "$ES_URL/_security/user/_has_privileges")" \
    || die "could not reach Elastic at $ES_URL"
  rm -f "$WORK/key.cfg"
  [[ "$code" == 200 ]] || die "$2's privilege check answered HTTP $code"
  # shellcheck disable=SC2086
  py check "$WORK/priv.json" "$2" $3
}
fails=0
if [[ "$REPLAY" == 1 ]]; then
  check_key "$KEY1_FILE" "key 1" "$KEY1_CHECKS" || fails=1
fi
check_key "$KEY2_FILE" "key 2" "$KEY2_CHECKS" || fails=1
check_key "$KEY3_FILE" "key 3" "$KEY3_CHECKS" || fails=1
[[ "$fails" == 0 ]] || die "a key's rights are not as they should be (FAIL lines above)"
say "Done. The keys are in place and checked."
