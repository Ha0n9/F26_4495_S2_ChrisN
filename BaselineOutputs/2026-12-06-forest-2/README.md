# Baseline outputs: forest 2 (6 to 7 December 2026)

Evidence from the rebuilt `auditlab.test` lab: a single-domain forest on
Windows Server 2022 (DC01) with a Windows 11 audit workstation (AUDIT01), a
tiered OU design, a Group Policy baseline, and LDAP signing enforced. Every
scan here was run from AUDIT01 as `AUDITLAB\audit_user`, an ordinary domain
user in a session that was not elevated, and every one completed all 8 checks.

| File | What it is |
|---|---|
| `scan-clean.json` | Clean lab before the Group Policy baseline, 6 December 2026, grace 30 days |
| `scan-hardened.json` | Clean lab after the Group Policy baseline, 6 December 2026, grace 30 days |
| `ground-truth.json` | What `Initialize-VulnerableLab.ps1` (commit `0441ba1`) recorded that it planted, 7 December 2026 |
| `scan-seeded.json` | The seeded lab, scan `09eda453`, 7 December 2026 08:33 UTC, grace 0 days |
| `pingcastle-privileged.xml`, `.html` | PingCastle 4.1.2 health check of the same seeded lab, privileged mode, 7 December 2026 |
| `pingcastle-nonprivileged.xml`, `.html` | The same health check in non-privileged mode, 7 December 2026 |

## Results

**Clean and hardened lab:** both scans return the same 2 findings, each
predicted before the scan ran. `AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP`
reports `adm.chris`, a deliberate named administrator (only the built-in
Administrator, RID 500, is excluded). `AD.ACCOUNT.LAPS_MISSING` reports the
domain, because the schema has not been extended for LAPS. The Group Policy
baseline added no further finding.

**Seeded lab against the ground truth:**

| Check | Expected | Detected | Missed | Extra |
|---|---|---|---|---|
| `AD.ACCOUNT.STALE_ENABLED` | 12 | 13 | 0 | `chris.user` |
| `AD.POLICY.WEAK_PASSWORD` | 1 | 1 | 0 | |
| `AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP` | 6 | 7 | 0 | `adm.chris` |
| `AD.PRIVILEGE.KERBEROASTING` | 4 | 4 | 0 | |
| `AD.PRIVILEGE.UNCONSTRAINED_DELEGATION` | 2 | 2 | 0 | |
| `AD.POLICY.RISKY_GPO` | 2 | 2 | 0 | |
| `AD.TRUST.RISKY_TRUST` | 0 | 0 | 0 | |
| `AD.ACCOUNT.LAPS_MISSING` | 1 | 1 | 0 | |

No object listed under `mustNotDetect` was reported (krbtgt, DC01,
SeBackupPrivilege). The two extras are states of the lab, not defects:
`adm.chris` carries over from the clean baseline, and `chris.user` has no
`lastLogonTimestamp` because DC01 was once restored to a point before that
account's first sign-in.

An earlier run on 6 December 2026, with the seeding script before commit
`0441ba1`, produced 12 extras. Ten came from two ground truth defects (the
LAPS object recorded as null, and fixture accounts missing from the stale
list), which that commit fixes. Its files were not kept, because the lab was
restored to its clean snapshot before the re-test.

## Cross-check against PingCastle

PingCastle 4.1.2 (free edition) was run against the seeded lab from AUDIT01,
once in privileged and once in non-privileged mode. Both runs raised the same
33 rules (18 with points) and the same global score of 90.

| Plainsight check | PingCastle | Comparison |
|---|---|---|
| `AD.POLICY.WEAK_PASSWORD` | A-MinPwdLen | Both detect; Plainsight's baseline is stricter (14 against 8) |
| `AD.ACCOUNT.STALE_ENABLED` | No rule | Different definition: PingCastle measures inactivity over time, like Plainsight at its default 30-day grace |
| `AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP` | P-Delegated, P-ProtectedUsers (8 Domain Admins) | Same membership, including Administrator, which Plainsight excludes |
| `AD.PRIVILEGE.KERBEROASTING` | No Kerberoasting rule; S-AesNotEnabled | Plainsight names the 4 SPN accounts |
| `AD.PRIVILEGE.UNCONSTRAINED_DELEGATION` | P-UnconstrainedDelegation (2) | Agree |
| `AD.POLICY.RISKY_GPO` | A-PwdGPO (1), P-PrivilegeEveryone (2) | Agree on 4 of 5 issues; PingCastle failed to parse the second cpassword value and does not score the guest account |
| `AD.TRUST.RISKY_TRUST` | No trusts | Agree |
| `AD.ACCOUNT.LAPS_MISSING` | A-LAPS-Not-Installed | Agree |

No seeded issue was found by PingCastle and missed by Plainsight. Twelve of
PingCastle's scoring rules cover areas outside Plainsight's eight checks, such
as the print spooler on the domain controller and NTLMv1 being allowed.

The PingCastle reports list the Group Policy password value they retrieved,
for the account `lab_local_admin`. In this lab it is random bytes written by
the seeding script in the format of a Group Policy Preferences ciphertext, not
an encrypted password, and it changes on every seeding run. A PingCastle
report from a real domain would contain a working credential in the same
place and must never be committed.

## What is safe to commit

Every account in this domain is a lab account. The fixture accounts were
created by `Implementation/Lab/Initialize-VulnerableLab.ps1`; `adm.chris`,
`chris.user` and `audit_user` were created by hand for the lab and hold no
personal data. Output from a real domain must never be committed.
