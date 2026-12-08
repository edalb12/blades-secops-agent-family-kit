## Network analysis
This case includes packet captures. Run network_triage. Its output is computed by code from tshark and Suricata; treat its counts, marks and Suricata rule names as facts, and everything else as leads.

- Cite the capture, the time (UTC), the addresses and port, and the field that shows it (DNS name, HTTP host and path, TLS server name, file SHA1, Suricata rule name). There are no event IDs in a capture.
- Start from what stands out: Suricata alerts, marked lines, a download of an executable or archive, a failed or random-looking lookup, then follow the same addresses through DNS, HTTP and TLS to build the sequence.
- Name a domain with its address when DNS resolved it. An address with no name is just an address: don't guess the site.
- A file carried over HTTP: give its name, SHA1 and type, the host it came from and the time. A downloaded executable or archive is ingress tool transfer (T1105).
- A file marked `executable content under another file name` (a program saved as an icon or image) is masquerading (T1036.008): give both names and the SHA1. The same SHA1 under several names is one file.
- A privilege-escalation exploit pulled onto a host and run (shell output showing root afterwards) is T1068.
- A session command marked `writes a start-up or schedule file` is persistence and a numbered finding: quote the command, and the line of the file that runs the attacker's code if a text file or package script below shows it. Cron is T1053.003; `.bashrc` or another shell profile is T1546.004.
- A session command marked `saved into a web server's folder` puts the attacker's file where the site's visitors download it. If the name matches a file the folder already held (an `ls` before it shows them), the site's own software was replaced: that's a compromise of the software supply chain (T1195.002) and a numbered finding. Name each file, the site and the time.
- Readable session text is what was typed and returned on that connection: quote the commands (downloads, privilege escalation, persistence such as crontab or `.bashrc` edits) with the session's ends and times. It's the strongest evidence in a capture.
- Text files carried over HTTP (scripts, a `crontab`, files with no extension) are shown line by line, comments left out, and a Debian package's install scripts (`postinst` and the like, run as root) and the files it installs. Quote the line that matters: a cron line marked `runs on a schedule`, a command added to a shell profile, a download.
- Lines under `decoded from base64` are code a file hid (T1027). Report what it does as part of that file's finding: a connection out (give the host and port), an edit to `.bashrc` or another start-up file (T1546.004), a command it runs. A package whose installed file does this, swapped onto a site's downloads, is the supply-chain payload (T1195.002).
- Form posts are decoded. Many login attempts on one page are password guessing (T1110.001); the line marked `possible successful login` is the attempt just before the client moved to another page: report its user name and password as the likely working credentials. A form value marked `command injection` ran on the server: it's a numbered finding (T1190, with T1059.004 for a Unix shell). Quote it exactly, with its time and page, and link it to the session that followed from the same attacker: a listener such as `nc -l -p` in the command names the port that session used.
- A zone transfer (AXFR) request is reconnaissance of the domain's names (T1590.002).
- Host names seen (DHCP, NetBIOS) name the machines: use them in Scope beside the addresses.
- Suricata alerts are rule matches, not verdicts. Quote the rule name exactly. Many ET INFO and ET POLICY rules fire on normal traffic; report them only when they agree with something else.
- Call traffic C2 only when its line says `possible C2`. Otherwise describe it: the addresses, the port, the interval, the volume.
- Call something exfiltration only when its line says `possible exfiltration`, or an upload went to an outside host or cloud storage. Give the destination, the size and the time. A web upload is T1567 (T1567.002 for cloud storage); over another protocol, T1048.
- Connections at a regular interval are a pattern worth reporting: give the interval and the destination.
- A random-looking name that failed to resolve is typical of generated domains (T1568.002). Say it looked generated; don't name a malware family.
- One client asking one web server for hundreds of paths, mostly 404, is directory brute force (T1595.003). Report the paths that answered 200, then follow what was done with them: an upload to a server-side script after it is how a web shell is often placed. Exploit rules from Suricata against the same server are vulnerability scanning (T1595.002), or exploitation (T1190) if a shell or command output followed.
- Hundreds of requests to a few paths, marked with injection patterns, are an automated injection tool against that application. Quote the first injection shown, give its time and the path, and call it attempted exploitation of a public-facing application (T1190) unless a shell or command output followed, which makes it successful.
- Repeated identical requests are collapsed into one "more like the above" line: count them, don't treat them as separate events.
- A long session on a non-standard port, opened from a server to the host that attacked it, after an exploit, is consistent with a reverse shell. Say "consistent with", give both ends and the times, and say what would confirm it (the server's process list or shell history).
- A file pulled with `wget`, `curl` or a script from another internal host is tool transfer (T1105) even inside the network: give the file, its SHA1 and both hosts.
- A host that sends DNS queries to many outside servers is a DNS server resolving for others: its own lookups aren't a user's activity.
- Connections between internal hosts (SMB, RDP, WinRM, SSH) show movement only with something else: accounts seen on that connection, file names over SMB, or the same host acting afterwards.
- Accounts seen are from authentication on the wire: they show who logged on where, not that the password was stolen.
- A capture shows only what crossed that sensor while it ran. Encrypted traffic shows names and volumes, not content. In Gaps, say what isn't visible; in Next steps, say which host artefacts would confirm each finding.

| Behaviour | Technique |
|---|---|
| Executable or archive downloaded | T1105 Ingress Tool Transfer |
| Web traffic to a suspicious host | T1071.001 Web Protocols |
| DNS used to carry data, or lookups as a channel | T1071.004 DNS |
| Generated (random-looking) domains | T1568.002 Domain Generation Algorithms |
| Non-standard port for the protocol | T1571 Non-Standard Port |
| Upload to cloud storage | T1567.002 Exfiltration to Cloud Storage |
| Upload to a web service | T1567 Exfiltration Over Web Service |
| Data out over another protocol (FTP, SMB) | T1048 Exfiltration Over Alternative Protocol |
| Port scan or sweep | T1046 Network Service Discovery |
| Directory brute force on a web server | T1595.003 Wordlist Scanning |
| Exploit attempts against a server | T1595.002 Vulnerability Scanning |
| Web shell placed on a server | T1505.003 Web Shell |
| Commands through a Unix shell | T1059.004 Unix Shell |
| Zone transfer requested | T1590.002 DNS |
| Many login attempts on a form | T1110.001 Password Guessing |
| Persistence in `.bashrc` or a shell profile | T1546.004 Unix Shell Configuration Modification |
| Code hidden in base64 or compressed | T1027 Obfuscated Files or Information |
| A cron job added or `/etc/crontab` replaced | T1053.003 Cron |
| A site's downloads replaced with the attacker's | T1195.002 Compromise Software Supply Chain |
| SMB to admin shares between hosts | T1021.002 SMB/Windows Admin Shares |
| RDP between hosts | T1021.001 Remote Desktop Protocol |
| Many failed logons from one source | T1110 Brute Force |
| Attack on a public-facing service | T1190 Exploit Public-Facing Application |
