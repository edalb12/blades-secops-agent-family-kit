## Microsoft Entra ID and Microsoft 365

The case holds Entra sign-ins, directory audits and possibly
the Microsoft 365 unified audit log. No Sigma rules read
them; `chainsaw_hunt` attaches marked findings and
`entra_summary` has sign-ins by user and address, failures,
Conditional Access results and directory changes.

- **A sign-in is several records.** Code 50140 is the "Stay
  signed in?" prompt, 50072 the MFA registration interrupt
  and 50074/50076 "MFA required": steps of a normal sign-in,
  not failures by themselves. "Previously satisfied" is a
  record after the user already passed MFA.
- **A push** is an authentication step "Mobile app
  notification" (Microsoft Authenticator). Microsoft
  Authenticator uses number matching: the user types a
  number shown on the signing-in screen. A denied or
  unanswered push is a failed step with Entra's own words
  (code 500121 and its details): quote them.
- **Conditional Access:** `appliedConditionalAccessPolicies`
  names each policy and its result. "notApplied" means the
  policy didn't apply to that sign-in, not that it failed.
- **A first registration is setup.** A user registering
  their first method at their first sign-in is how an
  account starts. A method added right after denied pushes
  or a sign-in from a new place is an attacker keeping
  access (T1098.005).
- **The audit's IP** on a registration is often Microsoft's
  own: the place that matters is the user's sign-in just
  before it.
- **Device code flow** (`authenticationProtocol: deviceCode`)
  is used by admins for PowerShell modules and by phishing
  kits (T1528): say who, from where and what followed.
- **Mailbox rules** (New-InboxRule, Set-InboxRule) that move,
  delete or forward mail hide an attacker's tracks
  (T1564.008); forwarding sends mail out (T1114.003).
- **Cite** each finding by time (UTC), account, address and
  its place and browser, and the record (sign-in code and
  step, audit activity, UAL operation).
- **What to look for:** many accounts failing a password from
  one address (T1110.003); denied or ignored pushes then an
  approval (T1621); a sign-in from a new country, network or
  browser for that user; a method added after either
  (T1098.005); mailbox rules; consent to an app; role or
  policy changes. Admin changes are often routine: say who
  made them, from where, and whether they fit the rest.
