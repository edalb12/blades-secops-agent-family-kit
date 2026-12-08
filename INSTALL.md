# Install

One machine runs everything: the agents, the console, the tools. It needs
to reach Elastic and Kibana over https, and the model endpoint. The
installers download from the package archive, PyPI and GitHub;
docs/SECURITY.md lists every connection the kit makes.

Times are rough: the install itself is about ten minutes, most of it
downloading Python packages. Setting up Elastic and your profile is
another twenty.

## 0. Before you start

- Linux, Debian or Ubuntu, x86_64. An ordinary user with sudo.
- Python 3.12 or later, with `venv`; `git`, `curl`, `tar`, `openssl`.
- `iproute2` (the `ip` command) and a private IPv4 address on the
  machine: the console serves on a LAN address only.
- Elastic Stack 8 with Elastic Security. At least one Windows host
  enrolled with Elastic Agent, shipping the System and Windows
  integrations including Sysmon (process creation, with command lines).
- An Elastic user who may create API keys and import detection rules.
- The CA certificate that signs Elastic's and Kibana's https
  certificates, as a file on this machine.
- A model: any OpenAI-compatible chat completions endpoint and its key.
  The agents were built and scored on `gpt-oss-120b`.

## 1. Get the repository

    git clone <this repository's address> ~/secops-agent-family-kit
    cd ~/secops-agent-family-kit

## 2. Install into your home folder

    bash setup/install.sh --host NAME

`NAME` is the Windows host to watch, as Elastic names it in `host.name`.
The installer changes nothing outside your home folder. It:

- copies each component to `~/lab/<component>` as its own git
  repository (the agents read their own commit, and DFIR's sweep reads
  the core's scanner from the core's tag);
- builds the core's wheel and makes one Python environment per agent;
- puts the tools in `~/lab/bin` and the configuration in `~/lab/config`;
- makes the key folders under `~/.config` (mode 700) and places example
  profiles and an example pseudonym map, for you to edit.

Run it again at any time: what is already there is left as it is.
To update from an earlier release, `git pull` here and run it again: it
writes the tools and the `demo` command afresh and moves what a release
has moved (docs/RELEASE-NOTES.md).

Then put the tools on your PATH:

    echo 'export PATH="$HOME/lab/bin:$PATH"' >> ~/.bashrc
    export PATH="$HOME/lab/bin:$PATH"

If the installer said the browser did not install, install Playwright's
headless shell yourself and name it in `~/lab/config/kit.env`
(`IL_CHROMIUM`) and in `~/lab/config/commands.json` (`paths.chromium`):

    ~/lab/incidentlead-agent/.venv/bin/python3 -m pip install playwright
    ~/lab/incidentlead-agent/.venv/bin/python3 -m playwright install chromium-headless-shell
    find ~/.cache/ms-playwright -name chrome-headless-shell

## 3. Install the forensic tools

    sudo bash setup/install-tools.sh

Chainsaw and its mappings, the public Sigma rules, the ATT&CK bundle,
tshark and Suricata, at the versions the agents were built on. DFIR-Agent
cannot investigate without Chainsaw, the Sigma rules and the ATT&CK
bundle.

## 4. Try the console with sample data

Nothing but the install is needed for this. It proves the console, the
event stream and the sweep work on this machine.

    demo up

Open the address it prints, press Launch, and watch a sample run with
made-up data go by. Then:

    demo down

If `demo up` says a check failed, see docs/TROUBLESHOOTING.md.

## 5. Set up Elastic and Kibana

    bash ~/lab/detection-agent/demo/operator-setup.sh

It asks for your Elastic user and password (not shown), the Elastic and
Kibana addresses (`https://name:9200`, `https://name:5601`) and the CA
certificate. It then:

- makes two read-only API keys and writes each to the file its agent
  reads: the watcher's reader (the alerts index) and the agents' reader
  (`logs-*` and the alerts index);
- imports the live rule, "Lab live: Potentially Suspicious Execution
  From Parent Process In Public Folder", a public Sigma rule converted
  for Elastic, running every minute on `logs-*`;
- makes a data view for the report's links;
- checks every key's rights and prints PASS or FAIL for each.

It never prints a password or a key, never deletes a key, and makes no
second key when run again. To watch a rule of your own instead of the
one it imports, see docs/IMPLEMENTING.md.

Then tell the console where Kibana is reached from a browser, for the
links in the report (often the same address):

    demo links https://kibana.example:5601

## 6. Write and approve your profiles

A profile says what environment the agents are reading and how its data
is classed. No agent runs without an approved one.

Edit both files:

    ~/.local/state/secops-agent/profiles/lab-elastic.yml    (the logs)
    ~/.local/state/secops-agent/profiles/lab-alerts.yml     (the alerts)

Set `source.endpoint` to your Elastic address. Leave `data_class: lab`
only if that is true: a test environment whose data may be sent to the
model endpoint you configured. Read docs/SECURITY.md first.

The address is itself treated as sensitive. The example marks it
`lab_made`, which says the name is safe to show a model: right for a
name that exists only in a test environment. For any other name, delete
the two `lab_made` lines and put the host name in your pseudonym map
(step 7) before the first run.

Then approve each, under your own name:

    approve-profile lab-elastic --by "Your Name"
    approve-profile lab-alerts --by "Your Name"

Change a profile later and it must be approved again.

## 7. Write your pseudonym map and never-send list

    ~/.config/dfir-agent/pseudonyms.json    (mode 600)

`strings` and `ips` are pairs: a real name or address, and the stand-in
the model sees instead. `never` lists values that must never reach a
model or a report, whatever happens: a run stops if one would be sent.
The example's entries are placeholders. Put your own in: at least your
domain names, and anything you would not want in a prompt. The file
must keep at least one pair and one never value, or DFIR-Agent sends
nothing at all.

## 8. Give the agents their model key

    install -m 600 /dev/null ~/.openrouter-key
    nano ~/.openrouter-key                       (paste the key, one line)

Set the endpoint and the model in `~/lab/config/kit.env` if
they are not OpenRouter and `gpt-oss-120b`. For the hunter's and
Detection's own model runs, see docs/CONFIGURATION.md.

## 9. Open a spend window

A live run asks before it spends. With no window open, it does not run.

    spend --set dfir 5.00 --until 2027-01-31T00:00:00Z
    spend --set hunter 2.00 --until 2027-01-31T00:00:00Z

## 10. Check, then watch

    demo check --track live
    demo up --track live

Open the address it prints. The console says it is watching. When the
rule raises an alert on your host, the run starts by itself: the
investigation, the hunt, the report. To see the agents' steps in a
terminal as they happen:

    agent-feed --track live

To make the rule fire on a test host, run any program from
`C:\Users\Public` that starts PowerShell or cmd, for example copy
`cmd.exe` there and have it run `powershell -c whoami`. Do this only on
a host you are allowed to test on.

One watch handles one alert, then idles. `demo reset --track live` arms
it again. See docs/OPERATIONS.md.

## Removing it

Everything is under `~/lab`, `~/cases`, `~/hunts`, `~/.venvs/threathunter`,
`~/.config/{dfir-agent,threathunter,detection-agent,incidentlead-agent,triage-agent,secops-agent}`,
`~/.local/state/{secops-agent,incidentlead-demo,incidentlead-demo-live,dfir-agent}`
and `~/.cache/{dfir-agent,secops,pysigma,volatility3}`, with the model
key in `~/.openrouter-key` and, if the installer downloaded it, the
headless browser in `~/.cache/ms-playwright`. The API keys and the rule
are removed in Kibana (Stack Management, API keys; Security, Rules). The
tools that `install-tools.sh` put in `/opt` and `/usr/local/bin` are
removed with sudo.
