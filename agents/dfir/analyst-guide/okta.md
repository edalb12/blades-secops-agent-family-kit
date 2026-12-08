## Okta System Log

The case holds Okta System Log events. `chainsaw_hunt` runs
Sigma's Okta rules (they cover admin changes, not sign-in
attacks) and attaches marked sign-in findings;
`okta_summary` has sign-ins by user and by address.

- **A sign-in is several events.** The password check is
  `user.authentication.auth_via_mfa` with factor
  PASSWORD_AS_FACTOR; `user.session.start` SUCCESS follows
  the password alone, before MFA; `user.authentication.verify`
  is the sign-in completed. Don't call a session start after
  only a password a successful sign-in.
- **A denied push** is `auth_via_mfa` FAILURE
  INVALID_CREDENTIALS with factor OKTA_VERIFY_PUSH: the same
  result as a wrong password, told apart by the factor.
  ABANDONED is a challenge left unanswered or closed, not a
  person's action.
- **Two addresses per push:** the push is asked for from
  where the sign-in is (`system.push.send_factor_verify_push`)
  and answered from the user's phone. Name which address
  signed in and which answered.
- **Okta's own judgement:** `securityContext.isProxy`, and a
  risk level with reasons in `debugContext.debugData.risk`.
  Report them as Okta's, with what the events show beside
  them. `threatSuspected: false` means ThreatInsight did not
  flag it.
- **Platform, not people:** `system@okta.com` sets up the
  org; Okta's own servers can appear as the client of admin
  console SSO events.
- **Cite** each finding by time (UTC), eventType, account,
  address and its place and network.
- **What to look for:** many accounts failing from one
  address (password spray, T1110.003); denied pushes then an
  accepted one (MFA request generation, T1621); a factor
  enrolled by an attacker (device registration, T1098.005);
  admin roles granted, factors reset by an admin, sign-on
  policies weakened. An admin resetting a factor or editing
  a rule is often routine: say who did it, from where, and
  whether it fits the rest.
