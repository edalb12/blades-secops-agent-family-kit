## Memory analysis
This case includes memory images. Run memory_triage first. Its output is computed by code from Volatility 3; treat its labels as facts and everything else as leads.

- Process injection: shellcode, a full PE image or a reflective-loader stub in a process's private executable memory is strong evidence of code injected into that process, especially in a system process (spoolsv, svchost, lsass, explorer). Report the process, PID and what was found.
- "Other RWX regions with no recognisable header" are weak alone (.NET just-in-time compilation creates them). Do not report them as findings unless something else points at that process.
- A process whose parent is not running, with an unreadable command line, started long after boot, is suspicious, more so when it also holds an outside connection or sits alone in a later logon session.
- A later logon session (no processes from boot) is an interactive logon, console or RDP. Memory alone cannot tell which, or who logged on; say what would confirm it (Security 4624 logon type 10, RDP logs).
- Connections: name the owning process only when the tool resolved it. "Owner not resolved by Volatility" means unknown: do not guess the process. The same outside address seen from several hosts links those hosts to one intrusion. If that line is marked `possible C2`, report it as possible C2 (T1071): memory shows the connection, not what it carried. Without the mark, describe the connection and don't call it C2.
- Responder activity: processes labelled as acquisition tools are the responder collecting evidence. Activity in the same session in the minutes just before capture is likely the responder too; say so and do not report it as attacker activity without other evidence.
- Memory is a snapshot at capture time. Exited processes, closed connections and anything on disk are not visible. In Next steps, say which disk or log artefacts would confirm each finding (e.g. Prefetch, Amcache, the binary itself, Security and RDP logs).

| Behaviour | Technique |
|---|---|
| Code injected into another process | T1055 Process Injection |
| Reflective DLL or PE loaded in memory | T1620 Reflective Code Loading |
| Interactive remote logon (RDP) | T1021.001 Remote Desktop Protocol |
| Connection marked possible C2 | T1071 Application Layer Protocol |
