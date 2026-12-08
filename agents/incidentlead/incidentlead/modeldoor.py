"""The one door to a model."""
import json

from . import pin


def open_client(approved, pmap, *, url, key_file, model, log_path, never_file,
                tape=None, **settings):
    if never_file is None:
        raise ValueError("the never-send file (never_file) is required: "
                         "no client without one")
    core = pin.require()
    from secops_agent_core import model as M
    from secops_agent_core import profile as P
    if core is None:   # pragma: no cover
        raise ImportError("no core")
    P.check_run(approved, pmap)
    s = M.Settings(url=url, key_file=key_file, model=model, never_file=never_file,
                   data_class=approved.data_class, **settings)
    return M.Client(s, log_path, tape)


def ask(client, pmap, *, system, payload, name, schema, step):
    """One structured request: the payload as JSON, mapped; the reply's
    content parsed as JSON and unmapped. Errors are the core's."""
    msgs = [{"role": "system", "content": system},
            {"role": "user", "content": json.dumps(pmap.swap(payload), sort_keys=True)}]
    fmt = {"type": "json_schema",
           "json_schema": {"name": name, "strict": True, "schema": schema}}
    _, reply = client.complete(msgs, fmt, {"step": step, "agent": "incidentlead-agent"})
    content = reply["choices"][0]["message"]["content"]
    return pmap.unswap(json.loads(content))
