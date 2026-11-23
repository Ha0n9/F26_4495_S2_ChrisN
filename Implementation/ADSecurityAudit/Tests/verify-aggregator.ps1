<#
    Verification for Invoke-ADSecurityAudit, the aggregator.

    This covers the decision the aggregator makes about every check: whether
    it completed, failed, or completed over only part of its ground. That
    decision had no test before, because the aggregator called
    WindowsIdentity.GetCurrent directly and so could not run anywhere but
    Windows. The identity lookup now lives in Get-AuditExecutionContext,
    which this file replaces with a stub, and the rest runs on any platform.

    No domain, no RSAT and no Windows are required.

        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
        .\Tests\verify-aggregator.ps1
#>

$ErrorActionPreference = 'Stop'

$moduleRoot =
    if     (Test-Path "$PSScriptRoot\Private\New-AuditFinding.ps1")    { $PSScriptRoot }
    elseif (Test-Path "$PSScriptRoot\..\Private\New-AuditFinding.ps1") { (Resolve-Path "$PSScriptRoot\..").Path }
    else { throw "Cannot find the ADSecurityAudit module." }

. (Join-Path $moduleRoot 'Private\New-AuditFinding.ps1')
. (Join-Path $moduleRoot 'Public\Invoke-ADSecurityAudit.ps1')

$script:p = 0; $script:f = 0
function A($c, $l) { if ($c) { $script:p++; "  pass  $l" } else { $script:f++; "  FAIL  $l" } }

$SID = 'S-1-5-21-1111111111-2222222222-3333333333'

# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

function Get-ADDomain {
    param($Identity, $Current, $Server, $ErrorAction)
    [pscustomobject]@{
        DNSRoot       = 'auditlab.test'
        NetBIOSName   = 'AUDITLAB'
        DomainMode    = 'Windows2016Domain'
        PDCEmulator   = 'DC01.auditlab.test'
        DomainSID     = [pscustomobject]@{ Value = $SID }
    }
}

# Stands in for the one part of the aggregator that is Windows only.
function Get-AuditExecutionContext {
    param($Domain)
    [pscustomobject]@{ account = 'AUDITLAB\audit_user'; hadDomainAdminRights = $false }
}

function Get-Module {
    param($Name, $ListAvailable, $ErrorAction)
    [pscustomobject]@{ Version = [version]'0.1.0' }
}

# The aggregator resolves check functions through its own registry, so the
# tests redefine the real check names rather than inventing new ones.
function Test-WeakPasswordPolicy {
    param($DomainName)
    New-AuditFinding -CheckId 'AD.POLICY.WEAK_PASSWORD' -Severity 'High' -DomainName $DomainName `
        -AffectedObjects @() -Evidence @{ summary = 'stub' }
}

$script:staleBehaviour = 'finding'
function Test-StaleEnabledAccount {
    param($DomainName, $NewAccountGraceDays)
    switch ($script:staleBehaviour) {
        'throw'   { throw 'Access is denied' }
        'nothing' { return }
        default   {
            New-AuditFinding -CheckId 'AD.ACCOUNT.STALE_ENABLED' -Severity 'High' -DomainName $DomainName `
                -AffectedObjects @() -Evidence @{ summary = 'stub'; grace = $NewAccountGraceDays }
        }
    }
}

$script:adminBehaviour = 'finding'
function Test-ExcessiveAdminMembership {
    param($DomainName, $MaxNestingDepth)
    if ($script:adminBehaviour -in @('finding', 'both')) {
        New-AuditFinding -CheckId 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP' -Severity 'Critical' `
            -DomainName $DomainName -AffectedObjects @() -Evidence @{ summary = 'stub' }
    }
    if ($script:adminBehaviour -in @('partial', 'both')) {
        New-AuditPartialResult -CheckId 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP' `
            -Reason 'Nested membership was not followed beyond 2 levels.'
    }
}

function Test-KerberoastableAccount {
    param($DomainName)
    return
}

function Test-UnconstrainedDelegation {
    param($DomainName)
    return
}

function Test-RiskyTrust {
    param($DomainName, $ExcludedTrustTargets)
    return
}

$script:lapsBehaviour = 'nothing'

function Test-LapsDeployment {
    param($DomainName, $ExpiredGraceDays, $IncludeDisabledComputers, $ExcludedComputerNames)
    if ($script:lapsBehaviour -ne 'findingAndTwoPartials') { return }

    # The real shape this check can return: a finding about the computers it
    # classified, plus two markers for two separate things it could not settle.
    New-AuditFinding -CheckId 'AD.ACCOUNT.LAPS_MISSING' -Severity 'Medium' -DomainName $DomainName `
        -AffectedObjects @(
            New-AffectedObject -Name 'WS01$' -ObjectClass 'computer' `
                -DistinguishedName 'CN=WS01,DC=auditlab,DC=test' `
                -Attributes @{ issue = 'No AD-backed LAPS password found' }
        ) `
        -Evidence @{ summary = 'One computer holds no AD-backed LAPS expiration value.'; issueCount = 1 }

    New-AuditPartialResult -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
        -Reason '1 of the 3 computer(s) examined hold an expiration value that could not be read as a time.'
    New-AuditPartialResult -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
        -Reason 'No computer returned a readable expiration value, so lost read access cannot be ruled out.'
}

$script:gpoBehaviour = 'nothing'
function Test-RiskyGroupPolicy {
    param($DomainName, $SysvolPath)
    if ($script:gpoBehaviour -eq 'nothing') { return }

    # A finding and more than one marker from the same check, which is what
    # the group policy check produces when some policy folders could not be
    # opened and some files inside readable ones could not be parsed.
    New-AuditFinding -CheckId 'AD.POLICY.RISKY_GPO' -Severity 'Critical' -DomainName $DomainName `
        -AffectedObjects @() -Evidence @{ summary = 'stub' }
    New-AuditPartialResult -CheckId 'AD.POLICY.RISKY_GPO' -Reason '1 of 2 policy folder(s) could not be opened.'
    New-AuditPartialResult -CheckId 'AD.POLICY.RISKY_GPO' -Reason '2 XML file(s) could not be parsed.'
}

$outFile = Join-Path ([System.IO.Path]::GetTempPath()) "aggregator-test-$([guid]::NewGuid()).json"

function Run {
    param([hashtable] $Extra = @{})
    Invoke-ADSecurityAudit -OutputPath $outFile -PassThru -WarningAction SilentlyContinue @Extra
}

# ---------------------------------------------------------------------------
"`nA clean run"
$script:adminBehaviour = 'finding'
$script:staleBehaviour = 'finding'
$r = Run
A ($r.scan.checksRequested.Count -eq 8)              'requests every registered check'
A ($r.scan.checksCompleted.Count -eq 8)              'all eight complete'
A (@($r.scan.checksFailed).Count -eq 0)              'nothing failed'
A (@($r.scan.checksPartial).Count -eq 0)             'nothing partial'
A ($r.findings.Count -eq 3)                          'collects the findings'
A ($r.scan.executedBy.hadDomainAdminRights -eq $false) 'records the privilege it ran with'

# ---------------------------------------------------------------------------
"`nA check that throws"
$script:staleBehaviour = 'throw'
$r = Run
A (@($r.scan.checksFailed).Count -eq 1)              'the failure is recorded'
A ($r.scan.checksFailed[0].checkId -ceq 'AD.ACCOUNT.STALE_ENABLED') 'with its check id'
A ($r.scan.checksFailed[0].errorMessage -match 'denied') 'and its message'
A (-not ($r.scan.checksCompleted -contains 'AD.ACCOUNT.STALE_ENABLED')) 'and is not also completed'
A ($r.scan.checksCompleted.Count -eq 7)              'the other checks still ran'
$script:staleBehaviour = 'finding'

# ---------------------------------------------------------------------------
"`nA check that returns a partial result"
# The defect: a check that walked only part of its ground was recorded the
# same way as one that walked all of it, so the dashboard had no way to know
# the difference and presented an unexamined branch as a clean one.
$script:adminBehaviour = 'partial'
$r = Run
A (@($r.scan.checksPartial).Count -eq 1)             'the partial result is recorded'
A ($r.scan.checksPartial[0].checkId -ceq 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP') 'with its check id'
A ($r.scan.checksPartial[0].reason -match 'beyond 2 levels') 'with the reason it was truncated'
A ($r.scan.checksCompleted -contains 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP') 'still counted as completed, because it ran without error'
A (-not ($r.scan.checksFailed.checkId -contains 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP')) 'and not counted as failed, which would discard its findings'

# ---------------------------------------------------------------------------
"`nA partial result alongside real findings"
$script:adminBehaviour = 'both'
$r = Run
A ($r.findings.Count -eq 3)                          'the marker is not mistaken for a finding'
A (@($r.findings | Where-Object { $_.PSObject.Properties.Name -contains 'reason' }).Count -eq 0) 'no marker leaked into findings'
A (@($r.scan.checksPartial).Count -eq 1)             'and is still recorded as partial'
$ids = @($r.findings.checkId)
A ($ids -contains 'AD.PRIVILEGE.EXCESSIVE_ADMIN_MEMBERSHIP') 'the truncated check keeps the findings it did produce'

# ---------------------------------------------------------------------------
"`nThe written file carries it too"
$written = Get-Content -LiteralPath $outFile -Raw | ConvertFrom-Json
A ($null -ne $written.scan.checksPartial)            'checksPartial survives the JSON round trip'
A ($written.scan.checksPartial[0].reason -match 'beyond 2 levels') 'with its reason intact'

# ---------------------------------------------------------------------------
"`nSeveral partial results from one check"
# The group policy check can abandon ground in two different ways in the
# same run, and each gets its own marker. The aggregator must keep both
# rather than collapsing them, because they ask the reader to fix different
# things.
$script:adminBehaviour = 'finding'
$script:gpoBehaviour   = 'both'
$r = Run
$gpoPartials = @($r.scan.checksPartial | Where-Object { $_.checkId -eq 'AD.POLICY.RISKY_GPO' })
A ($gpoPartials.Count -eq 2)                         'both markers are recorded'
A (($gpoPartials.reason -join ' ') -match 'could not be opened') 'the folder one survives'
A (($gpoPartials.reason -join ' ') -match 'could not be parsed') 'and the file one'
A ($r.scan.checksCompleted -contains 'AD.POLICY.RISKY_GPO') 'the check still counts as completed'
A (-not ($r.scan.checksFailed.checkId -contains 'AD.POLICY.RISKY_GPO')) 'and not as failed'
A (@($r.findings | Where-Object { $_.checkId -eq 'AD.POLICY.RISKY_GPO' }).Count -eq 1) 'its finding is kept alongside the markers'
A (@($r.findings | Where-Object { $_.PSObject.Properties.Name -contains 'reason' }).Count -eq 0) 'and no marker leaked into findings'
$script:gpoBehaviour = 'nothing'

# The LAPS check returns the same shape, and for a reason worth keeping
# separate from the group policy case: its two markers describe a data problem
# and a permission problem, and an aggregator that kept only the first would
# turn an unresolved audit into a confident one.
$script:lapsBehaviour = 'findingAndTwoPartials'
$r = Run
$lapsPartials = @($r.scan.checksPartial | Where-Object { $_.checkId -eq 'AD.ACCOUNT.LAPS_MISSING' })
A ($lapsPartials.Count -eq 2)                        'both LAPS markers are recorded'
A (($lapsPartials.reason -join ' ') -match 'could not be read as a time') 'the unreadable-value one survives'
A (($lapsPartials.reason -join ' ') -match 'lost read access')            'and the read-access one'
A ($r.scan.checksCompleted -contains 'AD.ACCOUNT.LAPS_MISSING') 'the check still counts as completed'
A (-not ($r.scan.checksFailed.checkId -contains 'AD.ACCOUNT.LAPS_MISSING')) 'and not as failed'
A (@($r.findings | Where-Object { $_.checkId -eq 'AD.ACCOUNT.LAPS_MISSING' }).Count -eq 1) 'its finding is kept alongside the markers'
A (@($r.findings | Where-Object { $_.checkId -eq 'AD.ACCOUNT.LAPS_MISSING' })[0].affectedObjectCount -eq 1) 'with its affected object intact'
$written = Get-Content -Raw $outFile | ConvertFrom-Json
A (@($written.scan.checksPartial | Where-Object { $_.checkId -eq 'AD.ACCOUNT.LAPS_MISSING' }).Count -eq 2) 'and both survive the JSON round trip'
$script:lapsBehaviour = 'nothing'

# ---------------------------------------------------------------------------
"`nPer-check parameters still reach the check"
$script:adminBehaviour = 'finding'
$r = Run @{ CheckParameter = @{ 'AD.ACCOUNT.STALE_ENABLED' = @{ NewAccountGraceDays = 0 } } }
$stale = $r.findings | Where-Object checkId -eq 'AD.ACCOUNT.STALE_ENABLED'
A ($stale.evidence.grace -eq 0)                      'the parameter is passed through'

"`nA single requested check"
$r = Run @{ CheckId = @('AD.POLICY.WEAK_PASSWORD') }
A ($r.scan.checksRequested.Count -eq 1)              'only the requested check is run'
A ($r.findings.Count -eq 1)                          'and only its findings are collected'

Remove-Item -LiteralPath $outFile -ErrorAction SilentlyContinue

"`n$script:p passed, $script:f failed"
if ($script:f) { exit 1 }
