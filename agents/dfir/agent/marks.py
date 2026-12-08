"""The marks' list: every mark module's hunt
section, in the hunt's order. chainsaw_hunt attaches each entry
after the section it follows (HuntSection.follows), in one place;
a new mark adds its module here, not a line to triage.py."""
import host_inventory
import kerberos_tickets
import lsass_read
import mark_proxy
import process_net
import proxy_shell
import remote_exec
import replication
import service_path
import share_access
import small_case
import task_code
import task_once
import uac_bypass
import winrm_session
import wmi_launcher
import wmi_subscription

MODULES = (mark_proxy, replication, proxy_shell, lsass_read,
           winrm_session, task_code, remote_exec, task_once,
           uac_bypass, wmi_launcher, service_path,
           wmi_subscription, small_case, process_net, share_access,
           host_inventory, kerberos_tickets)
LIST = [m.HUNT_SECTION for m in MODULES]


class Seen:
    """What the listed sections read from the hunt's one pass over
    every event (triage._scan): each event, for mark_proxy, and the
    process starts, for task_once. rows(steps): their scan rows."""

    def __init__(self):
        self.proxy = mark_proxy.Seen()

    def add(self, eid, t, host, d, ch):
        self.proxy.add(eid, t, host, d, ch)

    def rows(self, steps):
        return self.proxy.rows() + task_once.rows(steps)
