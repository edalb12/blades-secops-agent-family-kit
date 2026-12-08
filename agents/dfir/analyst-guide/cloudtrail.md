## AWS CloudTrail

The case holds CloudTrail records: AWS API calls, one per
record. `chainsaw_hunt` runs Sigma's AWS rules over them;
`cloudtrail_summary` lists who called what.

- **Who** is `userIdentity`: `user/NAME` (an IAM user and
  its access key), `assumed-role/ROLE/SESSION` (temporary
  credentials), `root` (the account owner: rare, always a
  finding to name). Report the identity and its access key
  ID when shown.
- **AWS acting for itself** (`AWSService`, roles named
  `AWSServiceRoleFor...`) is the platform, not a person.
  Rules such as "STS AssumeRole Misuse" fire on it in bulk;
  don't report those as an attacker's.
- **Writes matter more than reads.** `readOnly: false`
  calls change the account. Discovery is many `List*`,
  `Describe*` and `Get*` calls in a burst from one identity.
- **A failed call** (`errorCode`, e.g. AccessDenied) was
  tried and refused: say it failed, and what it would have
  done.
- **Cite** each finding by time (UTC), event name, identity,
  source IP and the resource it named (trail, bucket, user,
  role, key).
- **Logging turned off** (StopLogging, DeleteTrail,
  PutEventSelectors, UpdateTrail on a trail) is defense
  evasion: name the trail, and whether logging came back.
- **Persistence and privilege:** new access keys or console
  passwords for a user (CreateAccessKey,
  CreateLoginProfile), new users or roles, policies
  attached, a role's trust policy changed. They are
  persistence when a finding ties them to misuse: a marked
  line, an outside address, logging turned off, a key or
  login used from somewhere else.
- **Exposure and exfiltration:** bucket policies or ACLs
  made public, snapshots or AMIs shared with another
  account.
- **Gaps:** CloudTrail records management events by
  default, not S3 object reads or Lambda invokes (data
  events), and arrives up to 15 minutes late. Say which
  were not collected when the case needs them.
