"""DFIR-Agent's way to a model: the core's model.Client."""
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace as NS

BACKEND = os.environ.get("DFIR_BACKEND", "openai")
MODEL = os.environ.get("DFIR_MODEL", "gpt-oss:120b")
OPENAI_URL = os.environ.get("DFIR_OPENAI_URL", "http://localhost:8000/v1")
KEY_FILE = Path(os.environ.get("DFIR_KEY_FILE",
                               str(Path.home() / ".openrouter-key")))
REASONING = os.environ.get("DFIR_REASONING")
PROVIDER = os.environ.get("DFIR_PROVIDER")
SLOTS = int(os.environ.get("DFIR_SLOTS", "2"))
MAP_FILE = Path.home() / ".config" / "dfir-agent" / "pseudonyms.json"
PROFILE_ROOT = Path(os.environ.get(
    "DFIR_ROOT", Path.home() / ".local" / "state" / "secops-agent"))
PROFILE = os.environ.get("DFIR_PROFILE", "lab-elastic")
LABEL = f"{MODEL}@{PROVIDER}" if PROVIDER else MODEL
if os.environ.get("DFIR_NO_MARKS") == "1":
    LABEL += " (no marks)"

LIVE_DEMO = "live-demo"
LIVE_WAITS_429 = (10, 20, 30, 40) + (2,) * 56
LIVE_RETRY_AFTER_MAX_S = 5
LIVE_RUN_429_S = 600
LIMITING = "the model's provider is limiting requests"
PROBE_TOKENS = 16
PROBE_ASK = "Reply with the one word: ready."


class ProviderLimiting(SystemExit):
    """The live demo role's patience with HTTP 429 has ended: the run
    stops. A SystemExit, so no step's `except Exception` (a report's
    extra rows, its polish) takes it for one failed call and goes on."""

    def __init__(self, words=LIMITING):
        super().__init__(words)

STOP = None
STATE_ROOT = ".local/state/dfir-agent"
STOP_FILE = STATE_ROOT + "/STOP"
OLD_STOP_FILES = (".config/dfir-agent/STOP",)


def stopped():
    """The reason a stop holds, or None."""
    if STOP:
        return STOP
    for name in (STOP_FILE, *OLD_STOP_FILES):
        f = Path.home() / name
        if f.exists():
            return ("DFIR-Agent is stopped (" + str(f) + "): "
                    + (f.read_text(errors="replace").strip()
                       or "no reason given")
                    + ". Nothing run, nothing sent.")
    return None


def set_stop(reason):
    """Write the stop file with its reason; returns its path."""
    f = Path.home() / STOP_FILE
    f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    f.write_text(reason.strip() + "\n")
    return f


def refuse():
    """Stop here, with the reason, while a stop holds."""
    why = stopped()
    if why:
        raise SystemExit(why)


def _clean(s):
    """Neutralise model control tokens (e.g. <|end|>) so history can \
be re-sent safely."""
    return (s or "").replace("<|", "<")


def endpoint():
    return OPENAI_URL


def list_models():
    """The endpoint's model names (GET /models: nothing from a case
    is sent)."""
    refuse()
    with urllib.request.urlopen(OPENAI_URL.rstrip("/") + "/models",
                                timeout=30) as r:
        return [m.get("id") for m in json.load(r).get("data") or []]


def _messages(messages):
    """The agent's history as chat-completions messages."""
    conv, pending = [], []
    for m in messages:
        if isinstance(m, dict):
            if m.get("role") == "tool":
                conv.append({"role": "tool",
                             "tool_call_id": (pending.pop(0) if pending
                                              else "call_0"),
                             "content": _clean(str(m.get("content", "")))})
            else:
                conv.append({"role": m["role"],
                             "content": _clean(m.get("content"))})
        else:
            d = {"role": "assistant",
                 "content": _clean(getattr(m, "content", ""))}
            raw = getattr(m, "raw_calls", None)
            if raw:
                d["tool_calls"] = raw
                pending = [c["id"] for c in raw]
            conv.append(d)
    return conv


def _tools(tools):
    if not tools:
        return None
    from ollama._utils import convert_function_to_tool
    return [convert_function_to_tool(f).model_dump(exclude_none=True)
            for f in tools]


def _args(text):
    """A tool call's arguments as a dict ({} when they don't parse)."""
    try:
        args = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return args if isinstance(args, dict) else {}


def _calls(msg, unswap):
    """(calls, raw_calls) of a reply's message. Arguments of a call
    are unswapped (lab -> real) for the tools; raw_calls go back into
    the history as sent."""
    calls, raw = [], []
    for tc in msg.get("tool_calls") or []:
        fn = tc.get("function") or {}
        name = (re.sub(r"[^A-Za-z0-9_].*$", "", fn.get("name") or "")
                or "invalid_tool")
        arg_text = _clean(fn.get("arguments") or "{}")
        calls.append(NS(function=NS(name=name,
                                    arguments=unswap(_args(arg_text)))))
        raw.append({"id": tc.get("id"), "type": "function",
                    "function": {"name": name, "arguments": arg_text}})
    return calls, raw


def _rescue(content, unswap):
    """A call written as text ("to=functions.<name> {...}"), or None."""
    m = re.search(r"to=functions\.(\w+)", content)
    if not m:
        return None
    j = re.search(r"\{.*\}", content, re.S)
    args = _args(j.group(0)) if j else {}
    return (NS(function=NS(name=m.group(1), arguments=unswap(args))),
            {"id": "rescued_0", "type": "function",
             "function": {"name": m.group(1), "arguments": json.dumps(args)}})


def _reply(reply, unswap):
    """The core's reply dict as the agent's loop reads it. The text
    stays as the model sent it (lab side)."""
    choice = reply["choices"][0]
    msg = choice.get("message") or {}
    thought = msg.get("reasoning_content") or msg.get("reasoning") or ""
    calls, raw = _calls(msg, unswap)
    content = msg.get("content") or ""
    rescued = None if calls else _rescue(content, unswap)
    if rescued:
        calls, raw, content = [rescued[0]], [rescued[1]], ""
    u = reply.get("usage") or {}
    return NS(
        message=NS(role="assistant", content=content,
                   tool_calls=calls or None, raw_calls=raw,
                   finish=choice.get("finish_reason"),
                   reasoning_chars=len(thought)),
        prompt_eval_count=int(u.get("prompt_tokens") or 0),
        eval_count=int(u.get("completion_tokens") or 0),
        provider=reply.get("provider"))


def tool_client(model):
    """A core Client whose body also carries the step's tools. The guard
    checks the whole body, tools included: complete() guards what
    body() returns. Nothing of the core is copied."""
    class ToolClient(model.Client):
        tools = None
        run_429_s = None
        waited_429_s = 0.0
        last_status = last_ms = None

        def body(self, messages, response_format, step=None):
            b = super().body(messages, response_format, step)
            if b.get("response_format") is None:
                b.pop("response_format", None)
            if self.tools:
                b["tools"] = self.tools
            return b

        def event(self, d):
            """The core's log line, written as it is. Kept from it:
            the last reply's status and time, and under a run total
            the run's 429 waits. The wait that would pass the total
            is not made: a stop line in its place, and the run stops
            (ProviderLimiting out of complete())."""
            if d.get("event") == "outcome":
                self.last_status, self.last_ms = d.get("status"), d.get("ms")
            if (self.run_429_s is not None and d.get("event") == "wait"
                    and d.get("status") == 429):
                if self.waited_429_s + d["seconds"] > self.run_429_s:
                    super().event({"event": "stop", "seq": d.get("seq"),
                                   "status": 429, "why": "provider_limiting",
                                   "waited_429_s": round(self.waited_429_s, 1),
                                   "run_429_s": self.run_429_s,
                                   "at": d.get("at")})
                    raise ProviderLimiting()
                self.waited_429_s += d["seconds"]
            super().event(d)

        def limiting(self):
            """True when a call under a run total failed on a 429
            (its own waits ran out)."""
            return self.run_429_s is not None and self.last_status == 429
    return ToolClient


class CoreChat:
    """ollama.Client.chat's shape over the core's Client."""

    def __init__(self, client, pmap, refused, agent_log=None):
        self.c, self.map, self.refused = client, pmap, refused
        self.agent_log = agent_log

    def chat(self, model, messages, tools=None, options=None):
        conv = self.map.swap(_messages(messages))
        self.c.tools = self.map.swap(_tools(tools))
        try:
            _, reply = self.c.complete(conv, None, {"step": "chat"})
        except self.refused as x:
            hits = re.findall(r"(\w+) at (\S+) \(", str(x))
            raise SystemExit("model request refused by the guard: "
                             "request not sent: " + ("; ".join(
                                 f"{r} at {w}" for r, w in hits)
                                 or "see model-log.jsonl"))
        except ProviderLimiting:
            self._limiting()
            raise
        except Exception:
            if not getattr(self.c, "limiting", lambda: False)():
                raise
            self._limiting()
            raise ProviderLimiting() from None
        return _reply(reply, self.map.unswap)

    def _limiting(self):
        """The stop, in agent-log.jsonl in fixed words (no value), so
        the console can say why the run ended."""
        if self.agent_log:
            from datetime import datetime, timezone
            with open(self.agent_log, "a") as f:
                f.write(json.dumps({
                    "time": datetime.now(timezone.utc).isoformat(),
                    "kind": "provider_limiting", "error": LIMITING}) + "\n")


def approved():
    """The run's approved profile, or stop with why."""
    from secops_agent_core import profile as core_profile
    try:
        return core_profile.load_for_run(PROFILE, root=PROFILE_ROOT)
    except core_profile.ProfileError as x:
        sys.exit(f"no approved profile {PROFILE!r} under {PROFILE_ROOT}"
                 f": {x}. Nothing is sent without a run's data class.")


def make_client(log_dir=None):
    """One CoreChat. Its request log (model-log.jsonl) and its tape
    (recording.jsonl, every body sent) go in log_dir (the run's
    folder), else ~/.cache/dfir-agent."""
    refuse()
    return build(log_dir)


class _NoSwap:
    """The control: the map's swap off, so the sweep is shown to see
    what the swap would have replaced. Only with a replaying tape,
    never live."""

    def swap(self, x):
        return x

    def unswap(self, x):
        return x


def agent_commit():
    """The agent's commit, for a tape's header (a tape set is
    known by it); None outside a git checkout."""
    import subprocess
    r = subprocess.run(["git", "-C", str(Path(__file__).resolve().parent),
                        "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip() or None if r.returncode == 0 else None


WINDOW_FILE = "case-window.json"
_UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
_RUN = re.compile(r"^eval-([a-z0-9][a-z0-9_-]*)-\d{8}-\d{4}-r\d+$")
KEYS_DIR = Path(__file__).resolve().parent.parent / "tests" / "cases"
NO_AS_OF = "no case-window.json in the case folder and no window_end in the key"


def _json_field(path, field):
    """A UTC time from a JSON file's field, or None (unreadable, not
    an object, no field or not a UTC time are all none)."""
    try:
        v = json.loads(Path(path).read_text()).get(field)
    except (OSError, ValueError, AttributeError):
        return None
    return v if isinstance(v, str) and _UTC.match(v) else None


def run_as_of(log_dir, keys_dir=None, lab=None):
    """(as_of, source) for the run whose folder is log_dir: source is
    "run-window" (the run folder's own case-window.json, which
    elastic_run writes), "case-window" or "key"; (None, None) when none
    says one. The case
    is the run folder's eval-<case>-<stamp>-r<n> name, else the folder's
    own name; its folder is the key's `evidence` path when the key has
    one, else <lab>/<case>."""
    t = _json_field(Path(log_dir) / WINDOW_FILE, "to")
    if t:
        return t, "run-window"
    name = Path(log_dir).name
    m = _RUN.match(name)
    case = m.group(1) if m else name
    key = Path(keys_dir or KEYS_DIR) / (case + ".json")
    try:
        ev = json.loads(key.read_text()).get("evidence")
    except (OSError, ValueError, AttributeError):
        ev = None
    folder = (Path(ev).expanduser() if isinstance(ev, str) and not ev.startswith("elastic:")
              else Path(lab or Path.home() / "lab") / case)
    t = _json_field(folder / WINDOW_FILE, "to")
    if t:
        return t, "case-window"
    t = _json_field(key, "window_end")
    return (t, "key") if t else (None, None)


def as_of_fields(as_of):
    """The header's as_of, or, with none, the note that says so."""
    return {"as_of": as_of} if as_of else {"as_of_note": NO_AS_OF}


def build(log_dir=None, tape=None, swap=True, probe=False):
    """The one way a CoreChat is made. tape None: the core's
    Recorder, live, and only when the stop is off. A replaying tape
    (a scripted model) opens no socket: the core's client takes its
    replies from the tape and never reads the key. swap False (the
    control) is refused unless the tape replays. probe: the probe's
    settings (settings())."""
    replay = bool(getattr(tape, "replaying", False))
    if not replay:
        refuse()
        if not swap:
            sys.exit("the swap is switched off only over a replaying tape")
    if BACKEND != "openai":
        sys.exit(f"DFIR_BACKEND={BACKEND}: the core's client speaks "
                 "chat completions only (ollama serves them at /v1)")
    prof = approved()
    from secops_agent_core import model, pseudonym
    from secops_agent_core import tape as core_tape
    pmap = pseudonym.Map.load(MAP_FILE)
    if not pmap:
        sys.exit(f"no pseudonym map at {MAP_FILE}: nothing is sent "
                 "without it")
    d = Path(log_dir) if log_dir else Path.home() / ".cache" / "dfir-agent"
    d.mkdir(parents=True, exist_ok=True)
    if tape is None:
        as_of, _ = run_as_of(d)
        tape = core_tape.Recorder({"agent": "dfir-agent", "model": LABEL,
                                   "map_sha256": pmap.digest,
                                   "commit": agent_commit(), "fence": "b7-rows",
                                   **prof.header(), **as_of_fields(as_of)})
        tape.attach(d / "recording.jsonl")
    elif hasattr(tape, "attach"):
        tape.attach(d / "recording.jsonl")
    s = settings(model, prof.data_class, probe=probe)
    return chat_for(model, s, d, None, tape=tape,
                    pmap=pmap if swap else _NoSwap(), probe=probe)


def live_demo(environ=None):
    """True under CASE_ROLE=live-demo exactly (the process's own
    environment when none is given)."""
    env = os.environ if environ is None else environ
    return env.get("CASE_ROLE") == LIVE_DEMO


def settings(model, data_class, environ=None, probe=False):
    """The run's model.Settings. The live demo role has its own 429
    patience (LIVE_WAITS_429, LIVE_RETRY_AFTER_MAX_S); every other
    role the core's. probe: one try, no waits, a 16-token reply."""
    kw = {"timeout_s": 900, "deadline_s": 1800}
    if probe:
        kw = {"timeout_s": 30, "deadline_s": 30, "waits": (),
              "waits_429": (), "max_tokens": {"probe": PROBE_TOKENS}}
    elif live_demo(environ):
        kw.update(waits_429=LIVE_WAITS_429,
                  retry_after_max_s=LIVE_RETRY_AFTER_MAX_S)
    return model.Settings(url=OPENAI_URL, key_file=KEY_FILE, model=MODEL,
                          provider=PROVIDER or "", reasoning=REASONING or "",
                          parallel=SLOTS, never_file=MAP_FILE,
                          data_class=data_class, **kw)


def chat_for(model, s, d, environ, tape, pmap, probe=False):
    """The CoreChat on settings s, its logs in folder d. Under the live
    demo role the run has its 429 total, and its stop is said in d's
    agent-log.jsonl."""
    c = tool_client(model)(s, d / "model-log.jsonl", tape=tape)
    live = live_demo(environ) and not probe
    if live:
        c.run_429_s = LIVE_RUN_429_S
    return CoreChat(c, pmap, model.Refused,
                    agent_log=d / "agent-log.jsonl" if live else None)


def probe(chat):
    """One tiny call through the run's client: (words, exit code)."""
    try:
        chat.c.complete(chat.map.swap([{"role": "user", "content": PROBE_ASK}]),
                        None, {"step": "probe"})
    except chat.refused:
        return "fails: refused", 4
    except Exception:
        st = chat.c.last_status
        return ("limiting", 3) if st == 429 else (f"fails: {st or 'no reply'}", 4)
    return f"answers {chat.c.last_ms} ms", 0


def probe_main(folder):
    """`llm.py probe DIR`: the probe, its model-log and tape in DIR,
    which is never a case's folder. Prints one line; the exit code."""
    d = Path(folder).expanduser().resolve()
    cases = (Path.home() / "cases").resolve()
    if d == cases or cases in d.parents:
        print("fails: not started")
        return 4
    try:
        chat = build(d, probe=True)
    except SystemExit:
        print("fails: not started")
        return 4
    words, code = probe(chat)
    print(words)
    return code


if __name__ == "__main__":
    if sys.argv[1:2] == ["probe"] and len(sys.argv) == 3:
        sys.exit(probe_main(sys.argv[2]))
    if sys.argv[1:] == ["stop"]:
        refuse()
        sys.exit(0)
    if sys.argv[1:3] == ["stop", "--set"] and " ".join(sys.argv[3:]).strip():
        set_stop(" ".join(sys.argv[3:]))
        refuse()
    sys.exit("usage: python3 -I agent/llm.py stop [--set REASON] | probe DIR")
