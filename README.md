# F26 CSIS 4495 S2: AD Security Auditing Tool

Applied research project, Douglas College, Fall 2026.
Student: Chris (Hoang Nghiem), individual project.

A PowerShell module that scans an Active Directory domain for common security
misconfigurations, paired with a local dashboard that presents each finding in
plain language with a severity rating and a specific remediation step. The
target user is a small IT team without a dedicated security specialist.

The tool runs as an ordinary domain user. It does not require, and is not
designed to be given, Domain Administrator rights.

## Getting started

See **[INSTALL.md](INSTALL.md)** for requirements, setup, running a scan and
viewing the results.

## Current state

All eight detection checks from the proposal are implemented and run end to
end, with the scan started from the dashboard itself. On 7 December 2026 all
eight were run against a seeded lab domain as an ordinary domain user and
compared with the seeding script's ground truth: no seeded object was missed,
and no object the checks must exclude was reported.

| Check | Id | State |
|---|---|---|
| Weak domain password policy | `AD.POLICY.WEAK_PASSWORD` | Implemented, validated in the lab |
| Stale enabled accounts | `AD.ACCOUNT.STALE_ENABLED` | Implemented, validated in the lab |
| Excessive privileged group membership | `AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP` | Implemented, validated in the lab, including nested membership |
| Kerberoasting exposure | `AD.PRIVILEGE.KERBEROASTING` | Implemented, validated in the lab |
| Unconstrained delegation | `AD.PRIVILEGE.UNCONSTRAINED_DELEGATION` | Implemented, validated in the lab |
| Risky group policy settings | `AD.POLICY.RISKY_GPO` | Implemented, validated in the lab |
| Risky domain or forest trusts | `AD.TRUST.RISKY_TRUST` | Implemented; the lab has no trust, so only the no-trust path is lab-verified |
| Local administrator passwords not backed up to AD by LAPS | `AD.ACCOUNT.LAPS_MISSING` | Implemented, AD-backed LAPS only; the lab covers the schema-not-extended case |

The lab results, the ground truth they were measured against, and how each
unexpected object was explained are in
[`BaselineOutputs/2026-12-06-forest-2/`](BaselineOutputs/2026-12-06-forest-2/README.md).

## Repository layout

```
DocumentsAndReports/      Proposal, progress reports, mid-course report
BaselineOutputs/          Lab scan results and ground truth, one folder per lab
Implementation/
  ADSecurityAudit/        PowerShell module: the detection engine
    Public/               Invoke-ADSecurityAudit, the aggregator
    Private/Checks/       One file per detection check
    Tests/                Assertions against stubbed AD cmdlets, no domain needed
  Lab/                    Script that seeds a lab domain with known-bad settings
  ad-audit-dashboard/     React and TypeScript dashboard
    server/               Local API that starts a scan on request
    public/data/          Finding dictionary, and the scan result being viewed
INSTALL.md                Requirements, setup and demo instructions
```

## How the pieces fit together

```
         AUDIT01 (ordinary domain user, RSAT only)
                        |
   +--------------------+--------------------+
   |                                         |
   v                                         v
PowerShell module  --writes-->  scan-result.json
   ^                                         |
   |                                         v
   |                               finding-dictionary.json
local API <--Run scan--  Dashboard  <--joins on checkId--+
                                         |
                                         v
                              plain language + remediation
```

Three layers, deliberately separate:

**The module detects.** It queries the domain and writes structured JSON. It
contains no explanation or remediation text at all.

**The finding dictionary explains.** Hand written content, one entry per check
id, holding the plain-language title, why the issue matters, and the steps to
fix it.

**The dashboard joins the two** on `checkId` and renders the result. It holds
no detection logic.

The JSON contract between them is documented in
[`Implementation/ad-audit-dashboard/CONTRACT.md`](Implementation/ad-audit-dashboard/CONTRACT.md),
and the TypeScript definitions in that project's `src/types/` are its typed
half.

## Design decisions worth knowing

**Low privilege by default.** An auditing tool that needs full control of a
domain in order to report on that domain's security is itself a risk, because
the account it needs is the account an attacker most wants. An administrator
grants the audit account read access to whatever they are willing to have
audited, and the tool reports honestly about anything it could not reach.

**A failed check is not a clean result.** A check that cannot run is recorded
separately from a check that ran and found nothing, and the dashboard shows
the difference. Reporting "no issues found" about ground the tool never looked
at would be the worst possible failure for a security tool.

**Scoring lives in the dashboard**, not the module, so the weighting can change
without re-running a scan against a production domain. The score states how
many checks it is based on, and gives no score at all when nothing was
examined.

**Groups are resolved by SID, never by name.** `Domain Admins` is localised, so
a name-based lookup finds nothing on a non-English domain and then reports a
clean result.

## Security note

Scan output contains live infrastructure detail: account names, group
structure, delegation paths. The dashboard and its API bind to the loopback
interface only and have no cloud dependency, and the API requires a token
generated when it starts.

Scan results from the isolated test lab are committed under `BaselineOutputs/`
as evidence, which is safe only because every account in that domain is a lab
account: the seeding script's fixtures, plus a few accounts created by hand
for the lab that hold no personal data. Output from a real domain must never
be committed; `.gitignore` excludes the dashboard's working copy for that
reason.
