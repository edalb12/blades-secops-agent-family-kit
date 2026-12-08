"""Fields a scenario's replay documents get by code: the ones Elastic
Agent's Windows integration adds at ingest that the evtx-as-JSON
conversion (demo_replay.to_ecs) does not make. A scenario names the
ones its rule needs (derive); nothing else is derived."""


DERIVABLE = ("host.os.type", "process.args")


def _next_arg(cmd):
    """(one argument, the rest) by the Windows rules, as Go's syscall
    readNextArg: 2n backslashes and a quote give n and toggle the quotes,
    2n+1 give n and a literal quote; "" inside quotes is a quote."""
    out, inquote, nslash, i = [], False, 0, 0
    while i < len(cmd):
        c = cmd[i]
        if c in " \t" and not inquote:
            return "".join(out) + "\\" * nslash, cmd[i + 1:]
        if c == '"':
            out.append("\\" * (nslash // 2))
            if nslash % 2:
                out.append(c)
            else:
                if inquote and cmd[i + 1:i + 2] == '"':
                    out.append(c)
                    i += 1
                inquote = not inquote
            nslash = 0
        elif c == "\\":
            nslash += 1
        else:
            out.append("\\" * nslash + c)
            nslash = 0
        i += 1
    return "".join(out) + "\\" * nslash, ""


def cmdline_args(cmd):
    """A Windows command line split into its arguments (process.args), as
    Elastic's Windows integration splits process.command_line."""
    args = []
    while cmd:
        if cmd[0] in " \t":
            cmd = cmd[1:]
            continue
        arg, cmd = _next_arg(cmd)
        args.append(arg)
    return args


def derive_fields(doc, names):
    """doc with each named field derived: host.os.type "windows" (every
    document here is from a Windows host), process.args from
    process.command_line when it has one."""
    bad = [n for n in names if n not in DERIVABLE]
    if bad:
        raise ValueError(f"fields I do not derive: {bad}")
    if "host.os.type" in names:
        doc.setdefault("host", {}).setdefault("os", {})["type"] = "windows"
    cl = (doc.get("process") or {}).get("command_line")
    if "process.args" in names and isinstance(cl, str) and cl:
        doc["process"]["args"] = cmdline_args(cl)
    return doc
