# Triage-Agent

A first slice: one alert in, a verdict with evidence out.

It is a library with no command of its own: IncidentLead's runner can
call it in process, and `triage_agent.reply.answer_file` answers a
request file. It is not in the live chain.

In code order (`triage_agent/run.py`):

1. **Intake**: the alert as a record.
2. **Expected?** An exact match on the known-good register closes it as
   expected, with the entry named.
3. **Playbook**: one is built, credential access, plus a generic path.
4. **Probe**: a bounded set of reads around the alert (the host's
   events near it), through the core's read-only client and the alerts
   profile.
5. **Grade**: one model call, with a closed set of answers.
6. **Route**: close, hold for a person, or hand to DFIR-Agent with a
   request to investigate.

The budget is held in code (`budget.py`): a run that reaches it stops
and says so, and the alert stays open for a person. With no skeptic
step built, it recommends a close only for `expected` or `benign` with
a named explanation; everything else goes on.

Its record is `secops-verdict/1` (`triage_agent/schemas/`).
