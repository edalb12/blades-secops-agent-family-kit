"""Data tables of the marks. Pure data; the code that reads them stays
in triage.py."""
import re

BEHAVIOURS = [
    ("WMI", r"\bwmi(c|prvse)?\b(?!\s+(event\s+)?"
     r"(subscription|consumer|binding))", ["T1047"]),
    ("WMI event subscription",
     r"\b__eventfilter\b|\bcommandlineeventconsumer\b"
     r"|\bactivescripteventconsumer\b"
     r"|\b__filtertoconsumerbinding\b"
     r"|\bwmi\s+(?:event\s+)?subscription\b", ["T1546.003"]),
    ("BITS job", r"\bbitsadmin\b|\bstart-bitstransfer\b",
     ["T1197"]),
    ("PsExec", r"\bpsexe(c|svc)", ["T1569.002", "T1021.002"]),
    ("remote service",
     r"\bsc(?:\.exe)?`?\s+\\{1,2}[\w.-]+\s+(?:create|start)\b",
     ["T1569.002", "T1021.002"]),
    ("remote command client", r"\bremote command client\b",
     ["T1569.002"]),
    ("remote command client to another host",
     r"\bremote command client\b[^\n]{0,400}?\(another host\)",
     ["T1021.002"]),
    ("service runs a command",
     r"\b(?:imagepath|binpath)\W{0,6}[^\n|]{0,40}?"
     r"\bcmd(?:\.exe)?\s+/c\b", ["T1569.002"]),
    ("comsvcs/MiniDump", r"\bcomsvcs\b|\bminidump\b",
     ["T1003.001"]),
    ("DCSync", r"\bdcsync\b", ["T1003.006"]),
    ("DCShadow", r"\bdc ?shadow\b", ["T1207"]),
    ("sdclt", r"\bsdclt\b", ["T1548.002"]),
    ("Run key", r"currentversion\\run\b|\brun[- ]keys?\b",
     ["T1547.001"]),
    ("password spraying", r"password[- ]spray",
     ["T1110.003"]),
    ("MFA fatigue",
     r"\bmfa[- ]fatigue\b|\bpush[- ](?:bomb\w*|fatigue|spam\w*"
     r"|flood\w*)\b|\bmfa[- ](?:bomb\w*|spam\w*|flood\w*)\b",
     ["T1621"]),
    ("MFA device registered",
     r"\b(?:new|added|second|additional|rogue|attacker'?s?)\b"
     r"[^.\n|]{0,40}?\b(?:mfa|factor|authenticator"
     r"|soft[_ -]?token|totp)\b[^.\n|]{0,40}?\b(?:enrol\w*"
     r"|regist\w*|add(?:ed|s)?|set up)\b"
     r"|\b(?:enrol\w*|regist\w*)\b[^.\n|]{0,40}?\b(?:new"
     r"|second|additional|rogue)\b[^.\n|]{0,30}?\b(?:mfa|factor"
     r"|authenticator|soft[_ -]?token|totp)\b", ["T1098.005"]),
    ("gpresult", r"\bgpresult\b", ["T1615"]),
    ("nltest /domain_trusts",
     r"\bnltest(?:\.exe)?\s+/domain_trusts\b", ["T1482"]),
    ("AntiVirusProduct",
     r"\bantivirusproduct\b|\bsecuritycenter2\b",
     ["T1518.001"]),
    ("share listing",
     r"\bget-smbshare\b|\bnet(?:\.exe)?\s+share\b", ["T1135"]),
    ("certutil decode",
     r"\bcertutil(?:\.exe)?`?\**[^\n|]{0,160}?\bde-?cod",
     ["T1140"]),
    ("remote folder listing",
     r"\b(?:get-childitem|gci|dir|ls)\s+[\"']?\\{2,}[\w.-]+"
     r"\\+[a-z]\$", ["T1083"]),
    ("cloud logging impaired",
     r"\b(?:stoplogging|deletetrail|puteventselectors|updatetrail"
     r"|deleteflowlogs|deleteresolverquerylogconfig)\b"
     r"|\blogging turned off or narrowed\b", ["T1685.002"]),
    ("firewall rule added",
     r"\bfirewall rule\s+['\"`][^'\"`\n]+['\"`]\s+(?:added|changed)\b"
     r"|\bnew-netfirewallrule\b|\bnetsh\b[^\n|]{0,40}?\bfirewall\b"
     r"[^\n|]{0,40}?\badd\b", ["T1686.003"]),
    ("unsigned DLL run by rundll32",
     r"\brundll32(?:\.exe)?`?\s+(?:ran|runs|run|loaded|loads)\s+"
     r"(?:an?\s+)?unsigned\s+dll\b", ["T1218.011"]),
    ("unsigned DLL run by regsvr32",
     r"\bregsvr32(?:\.exe)?`?\s+(?:ran|runs|run|loaded|loads)\s+"
     r"(?:an?\s+)?unsigned\s+dll\b", ["T1218.010"]),
    ("local data staging",
     r"\blocal data staging\b|\bstag(?:ed|ing) (?:folder|director\w*)\b"
     r"|\bdata (?:was |were )?staged\b", ["T1074.001"]),
    ("registry query", r"\breg(?:\.exe)?`?\s+query\b",
     ["T1012"]),
    ("files deleted on another host",
     r"\b(?:remove-item|del|erase)\b[^\n|]{0,40}?"
     r"\\{2}[\w.-]+\\{1,2}[a-z]\$", ["T1070.004"]),
    ("whoami", r"\bwhoami\b|\$env:username\b|\bquser\b"
     r"|\bquery\s+user\b", ["T1033"]),
    ("local accounts",
     r"\bwin32_useraccount\b|\bget-localuser\b",
     ["T1087.001"]),
    ("local groups", r"\bget-localgroup(?:member)?\b"
     r"|\bnet(?:\.exe)?\s+localgroup\b", ["T1069.001"]),
    ("systeminfo", r"\bsysteminfo\b", ["T1082"]),
    ("process list",
     r"\btasklist\b|\bget-process\b"
     r"|\bwin32_process\b(?![^\n|]{0,40}\bcreate\b)",
     ["T1057"]),
    ("ipconfig", r"\bipconfig\b", ["T1016"]),
    ("netstat", r"\bnetstat\b|\bget-nettcpconnection\b",
     ["T1049"]),
    ("Clear-History", r"\bclear-history\b", ["T1070.003"]),
    ("event log clear",
     r"\bwevtutil(?:\.exe)?\s+cl\b|\bclear-eventlog\b",
     ["T1685.005"]),
    ("files encrypted",
     r"\.locked\b|\bfiles?\s+(?:were\s+|was\s+)?encrypted\b"
     r"|\bencrypt(?:ed|ing|s)?\s+(?:the\s+|all\s+|their\s+"
     r"|users?'?\s+|\d+\s+)?(?:files|documents)\b"
     r"|\bransom\s+note\b", ["T1486"]),
    ("recovery inhibited",
     r"\bdelete\s+shadows\b|\bshadowcopy\s+delete\b"
     r"|\brecoveryenabled\b", ["T1490"]),
    ("VSS stopped", r"\bsc(?:\.exe)?\s+(?:stop|config)\s+vss\b",
     ["T1489"]),
]


EVASION = [
    ("Defender turned off or excluded",
     r"set-mppreference\b[^\r\n]{0,200}?-disable\w+"
     r"\s*:?\s*(?:\$true|1|true)\b"
     r"|add-mppreference\b[^\r\n]{0,200}?-exclusion"
     r"|\bsc(?:\.exe)?\s+(?:stop|config)\s+windefend\b"
     r"|disableantispyware[^\r\n]{0,40}?\b1\b",
     ["set-mppreference", "add-mppreference",
      "disablerealtimemonitoring", "windefend",
      "disableantispyware"]),
    ("firewall turned off",
     r"\bnetsh(?:\.exe)?\s+(?:advfirewall|firewall)\s+"
     r"set\b[^\r\n]{0,120}?\b(?:state\s+off"
     r"|opmode\s+disable|mode=disable)\b"
     r"|set-netfirewallprofile\b[^\r\n]{0,120}?"
     r"-enabled\s*:?\s*(?:\$false|false|0)\b",
     ["advfirewall", "set-netfirewallprofile", "netsh"]),
    ("PowerShell history turned off or deleted",
     r"set-psreadlineoption\b[^\r\n]{0,80}?savenothing"
     r"|(?:remove-item|\bdel|\brm)\b[^\r\n]{0,200}?"
     r"consolehost_history",
     ["set-psreadlineoption", "savenothing",
      "consolehost_history"]),
    ("event logs cleared",
     r"\bclear-eventlog\b|\bremove-eventlog\b"
     r"|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b"
     r"|\.clearlog\s*\(",
     ["clear-eventlog", "remove-eventlog", "wevtutil",
      "clearlog"]),
    ("USN journal deleted",
     r"\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b",
     ["deletejournal", "fsutil"]),
    ("Windows audit logging turned off",
     r"\b(?:processcreationincludecmdline_enabled"
     r"|enable(?:scriptblock|module)logging|enabletranscripting)"
     r"\b[^\r\n]{0,60}?(?:/d|-value)\s+[\"']?0\b"
     r"|\bauditpol(?:\.exe)?[\"']?\s+(?:/clear|/remove\b"
     r"|/set\b[^\r\n]{0,160}?:\s*disable\b)"
     r"|\bwevtutil(?:\.exe)?[\"']?\s+(?:sl|set-log)\b[^\r\n]{0,120}?"
     r"/e(?:nabled)?:false\b",
     ["processcreationincludecmdline", "auditpol",
      "scriptblocklogging", "modulelogging", "transcripting",
      "wevtutil", "auditing", "audit policy", "audit logging"]),
    ("Explorer set to hide file extensions or hidden files",
     r"\bhidefileext\b[^\r\n]{0,60}?(?:/d|-value)\s+[\"']?1\b"
     r"|\bshowsuperhidden\b[^\r\n]{0,60}?(?:/d|-value)\s+[\"']?0\b"
     r"|\\explorer\\advanced\b[^\r\n]{0,80}?(?:/v|-name)\s+"
     r"[\"']?hidden\b[\"']?[^\r\n]{0,60}?(?:/d|-value)\s+[\"']?2\b",
     ["hidefileext", "showsuperhidden", "hidden files",
      "file extensions"]),
]


EVASION = [(a, re.compile(b, re.I), c) for a, b, c in EVASION]


AUDIT_SUBCAT = {
    "0CCE9210": "Security State Change",
    "0CCE9211": "Security System Extension",
    "0CCE9212": "System Integrity",
    "0CCE9213": "IPsec Driver",
    "0CCE9214": "Other System Events",
    "0CCE9215": "Logon", "0CCE9216": "Logoff",
    "0CCE9217": "Account Lockout", "0CCE921B": "Special Logon",
    "0CCE921C": "Other Logon/Logoff Events",
    "0CCE922B": "Process Creation", "0CCE922C": "Process Termination",
    "0CCE922F": "Audit Policy Change",
    "0CCE9235": "User Account Management",
    "0CCE9237": "Security Group Management",
    "0CCE923F": "Credential Validation",
    "0CCE9242": "Kerberos Authentication Service",
    "0CCE9243": "Network Policy Server",
}


PS_KEYWORDS = [
    "iex",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "invoke-webrequest",
    "start-bitstransfer",
    "invoke-mimikatz",
    "sekurlsa",
    "minidump",
    "lsass",
    "new-service",
    "sc.exe",
    "schtasks",
    "register-scheduledtask",
    "currentversion\\run",
    "add-mppreference",
    "set-mppreference",
    "amsi",
    "virtualalloc",
    "createthread",
    "reflection.assembly",
    "-windowstyle hidden",
    "bypass",
]


PS_BEHAVIOURS = [
    (
        "in-memory shellcode loader",
        [["virtualalloc"], ["createthread", "getdelegateforfunctionpointer"]],
    ),
    (
        "download cradle",
        [
            [
                "downloadstring",
                "downloadfile",
                "invoke-webrequest",
                "start-bitstransfer",
            ]
        ],
    ),
    ("Defender tampering", [["add-mppreference", "set-mppreference"]]),
    (
        "persistence",
        [
            [
                "new-service",
                "sc.exe",
                "schtasks",
                "register-scheduledtask",
                "currentversion\\run",
            ]
        ],
    ),
    ("credential access", [["mimikatz", "sekurlsa", "lsass", "minidump"]]),
    ("AMSI bypass", [["amsi"]]),
]
