# The directory snapshot: read-only, an allowlist of LDAP attributes.
#
# Run on the domain controller. It asks LDAP for these attributes and no others
# (DirectorySearcher.PropertiesToLoad), so nothing else is read:
#   sAMAccountName, objectSid, objectClass, distinguishedName, member,
#   dNSHostName, operatingSystem
# Nothing password-related, no LAPS, no DPAPI, no backup keys.
# Disabled accounts are found by a filter on the disabled bit; the
# flag value itself is never read or written out. It writes nothing
# on the host and changes nothing: one JSON object on stdout, which
# incidentlead/path/directory.py reads and refuses if it holds any
# other field.
$ErrorActionPreference = 'Stop'
$Allow = @('samaccountname', 'objectsid', 'objectclass', 'distinguishedname',
           'member', 'dnshostname', 'operatingsystem')

function Read-Objects([string]$Filter, [string[]]$Props) {
    $root = [ADSI]''
    $s = New-Object System.DirectoryServices.DirectorySearcher($root)
    $s.Filter = $Filter
    $s.PageSize = 500
    $s.PropertiesToLoad.Clear()
    foreach ($p in $Props) {
        if ($Allow -notcontains $p.ToLower()) { throw "not on the allowlist: $p" }
        [void]$s.PropertiesToLoad.Add($p)
    }
    $out = @()
    foreach ($r in $s.FindAll()) {
        $o = [ordered]@{}
        foreach ($p in $Props) {
            $k = $p.ToLower()
            $v = $r.Properties[$k]
            if ($k -eq 'objectsid') {
                $o[$p] = if ($v.Count) {
                    (New-Object System.Security.Principal.SecurityIdentifier($v[0], 0)).Value
                } else { $null }
            } elseif ($k -eq 'member' -or $k -eq 'objectclass') {
                $o[$p] = @($v | ForEach-Object { [string]$_ })
            } else {
                $o[$p] = if ($v.Count) { [string]$v[0] } else { $null }
            }
        }
        $out += [pscustomobject]$o
    }
    return , $out
}

$base = ([ADSI]'LDAP://RootDSE').defaultNamingContext
$userProps = @('sAMAccountName', 'objectSid', 'distinguishedName')
$snap = [ordered]@{
    format    = 'incidentlead-directory-raw/1'
    taken_at  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    host      = [string]$env:COMPUTERNAME
    base      = [string]$base
    users     = Read-Objects '(&(objectCategory=person)(objectClass=user))' $userProps
    disabled  = Read-Objects '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))' @('distinguishedName')
    groups    = Read-Objects '(objectClass=group)' @('sAMAccountName', 'objectSid', 'distinguishedName', 'member')
    computers = Read-Objects '(objectClass=computer)' @('sAMAccountName', 'objectSid', 'distinguishedName', 'dNSHostName', 'operatingSystem')
    disabled_computers = Read-Objects '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=2))' @('distinguishedName')
}
$snap | ConvertTo-Json -Depth 6 -Compress
