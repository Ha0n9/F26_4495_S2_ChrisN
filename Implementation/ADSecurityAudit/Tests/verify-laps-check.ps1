<#
    Verification for Test-LapsDeployment.

    Runs against stubbed Get-ADRootDSE, Get-ADObject and Get-ADComputer, so it
    needs no domain and no LAPS installation. The stubs record what was asked
    for, which is what makes the central assertion of this suite possible: that
    no query this check issues ever names a LAPS password attribute.

        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
        .\Tests\verify-laps-check.ps1
#>

$ErrorActionPreference = 'Stop'

$moduleRoot =
    if     (Test-Path "$PSScriptRoot\Private\New-AuditFinding.ps1")    { $PSScriptRoot }
    elseif (Test-Path "$PSScriptRoot\..\Private\New-AuditFinding.ps1") { (Resolve-Path "$PSScriptRoot\..").Path }
    else { throw "Cannot find the ADSecurityAudit module." }

. (Join-Path $moduleRoot 'Private\New-AuditFinding.ps1')
. (Join-Path $moduleRoot 'Private\Checks\Test-LapsDeployment.ps1')

$script:p = 0; $script:f = 0
function A($c, $l) { if ($c) { $script:p++; "  pass  $l" } else { $script:f++; "  FAIL  $l" } }

# The check can return a finding together with one or more partial results, so
# the tests pull each apart by type name rather than by position. Doing it by
# index would make an assertion pass or fail depending on the order the check
# happens to emit things in.
function Find-Finding  { param($Output) @(@($Output) | Where-Object { $_ -and $_.PSObject.TypeNames -notcontains 'ADSecurityAudit.PartialResult' })[0] }
function Find-Partials { param($Output) @(@($Output) | Where-Object { $_ -and $_.PSObject.TypeNames -contains 'ADSecurityAudit.PartialResult' }) }

$LEGACY_EXPIRY  = 'ms-Mcs-AdmPwdExpirationTime'
$WINDOWS_EXPIRY = 'msLAPS-PasswordExpirationTime'

# Every attribute of either generation that holds, or has ever held, a
# password. If one of these reaches a query, this check has stopped being a
# tool that needs no trust with credentials.
$PASSWORD_ATTRIBUTES = @(
    'ms-Mcs-AdmPwd'
    'msLAPS-Password'
    'msLAPS-EncryptedPassword'
    'msLAPS-EncryptedPasswordHistory'
    'msLAPS-EncryptedDSRMPassword'
    'msLAPS-EncryptedDSRMPasswordHistory'
)

# The same names as regexes that will not match inside a longer attribute
# name, so ms-Mcs-AdmPwdExpirationTime does not read as ms-Mcs-AdmPwd.
$BOUNDED = @{}
foreach ($attribute in $PASSWORD_ATTRIBUTES) {
    $BOUNDED[$attribute] = '(?<![A-Za-z0-9-])' + [regex]::Escape($attribute) + '(?![A-Za-z0-9-])'
}
# The guard has to fail on the real thing and pass on the lookalike, or it
# proves nothing about the runs below.
A ('(lDAPDisplayName=ms-Mcs-AdmPwd)' -match $BOUNDED['ms-Mcs-AdmPwd'])                 'the leak guard catches a real password attribute'
A (-not ('(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)' -match $BOUNDED['ms-Mcs-AdmPwd'])) 'and does not fire on the expiration attribute'
A (-not ('msLAPS-PasswordExpirationTime' -match $BOUNDED['msLAPS-Password']))          'nor on the Windows LAPS expiration attribute'
A ('"msLAPS-Password": "x"' -match $BOUNDED['msLAPS-Password'])                        'but does catch the Windows LAPS password attribute'

$UAC_WORKSTATION = 0x1000
$UAC_SERVER      = 0x2000      # a writable domain controller

# ---------------------------------------------------------------------------
# Stubs. Everything asked of the directory is recorded.
# ---------------------------------------------------------------------------

$script:legacyInSchema  = $false
$script:windowsInSchema = $false
$script:computers       = @()
$script:asked           = @()     # every property name requested, ever
$script:schemaFilters   = @()
$script:lastServer      = $null
$script:rootDse         = $null

function Get-ADRootDSE {
    param($Server, $ErrorAction)
    $script:lastServer = [string] $Server
    if ($null -ne $script:rootDse) { return $script:rootDse }
    return [pscustomobject]@{
        schemaNamingContext   = 'CN=Schema,CN=Configuration,DC=auditlab,DC=test'
        defaultNamingContext  = 'DC=auditlab,DC=test'
    }
}

function Get-ADObject {
    param($Identity, $Filter, $LDAPFilter, $SearchBase, $Properties, $Server, $ErrorAction)
    $script:schemaFilters += [string] $LDAPFilter
    if ($Properties) { $script:asked += @($Properties) }
    if ([string] $LDAPFilter -match [regex]::Escape($WINDOWS_EXPIRY)) {
        if ($script:windowsInSchema) { return @([pscustomobject]@{ Name = $WINDOWS_EXPIRY }) }
        return @()
    }
    if ([string] $LDAPFilter -match [regex]::Escape($LEGACY_EXPIRY)) {
        if ($script:legacyInSchema) { return @([pscustomobject]@{ Name = $LEGACY_EXPIRY }) }
        return @()
    }
    return @()
}

function Get-ADComputer {
    param($Identity, $Filter, $LDAPFilter, $Properties, $Server, $ErrorAction)
    if ($Properties) { $script:asked += @($Properties) }
    return $script:computers
}

<#
    One computer. Expiration times are given as DateTime for readability and
    converted to the FILETIME the directory would hold, so the stub returns
    what the real attribute returns rather than what is convenient.
#>
function C {
    param(
        [string] $Name,
        $WindowsExpiry = $null,
        $LegacyExpiry  = $null,
        [int]    $Uac  = $UAC_WORKSTATION,
        $Enabled       = $true,
        [string] $OperatingSystem = 'Windows 11 Enterprise',
        $LastLogon     = $null,
        $RawWindows,                     # set instead of WindowsExpiry to inject a raw value
        [switch] $AsString               # return the FILETIME as a string, as some modules do
    )
    $toFileTime = {
        param($d)
        if ($null -eq $d) { return $null }
        $t = ([datetime] $d).ToFileTimeUtc()
        if ($AsString) { return [string] $t }
        return $t
    }
    $obj = [pscustomobject]@{
        Name              = $Name
        SamAccountName    = "$Name`$"
        DistinguishedName = "CN=$Name,OU=Workstations,DC=auditlab,DC=test"
        ObjectClass       = 'computer'
        userAccountControl = $Uac
        Enabled           = $Enabled
        OperatingSystem   = $OperatingSystem
        LastLogonDate     = $LastLogon
    }
    $w = if ($PSBoundParameters.ContainsKey('RawWindows')) { $RawWindows } else { & $toFileTime $WindowsExpiry }
    $obj | Add-Member -NotePropertyName $WINDOWS_EXPIRY -NotePropertyValue $w
    $obj | Add-Member -NotePropertyName $LEGACY_EXPIRY  -NotePropertyValue (& $toFileTime $LegacyExpiry)
    return $obj
}

function Reset-Fixture {
    param([switch] $Windows, [switch] $Legacy)
    $script:legacyInSchema  = [bool] $Legacy
    $script:windowsInSchema = [bool] $Windows
    $script:computers       = @()
    $script:asked           = @()
    $script:schemaFilters   = @()
    $script:lastServer      = $null
    $script:rootDse         = $null
}

function Run {
    param([hashtable] $Extra = @{})
    Test-LapsDeployment -DomainName 'auditlab.test' @Extra
}

$future = (Get-Date).ToUniversalTime().AddDays(20)
$recent = (Get-Date).ToUniversalTime().AddDays(-2)     # inside the default 7 day grace
$stale  = (Get-Date).ToUniversalTime().AddDays(-90)

# ---------------------------------------------------------------------------
"`nThe FILETIME helper on its own"
A ($null -eq (ConvertFrom-LapsFileTime -Value $null))        'no value gives no date'
A ($null -eq (ConvertFrom-LapsFileTime -Value ''))           'an empty string gives no date'
A ($null -eq (ConvertFrom-LapsFileTime -Value '   '))        'whitespace gives no date'
A ($null -eq (ConvertFrom-LapsFileTime -Value 0))            'zero is not a date in 1601'
A ($null -eq (ConvertFrom-LapsFileTime -Value '0'))          'nor is zero as a string'
A ($null -eq (ConvertFrom-LapsFileTime -Value -5))           'a negative value gives no date'
A ($null -eq (ConvertFrom-LapsFileTime -Value 'not a time')) 'junk gives no date rather than throwing'
A ($null -eq (ConvertFrom-LapsFileTime -Value '99999999999999999999')) 'a value too large for Int64 gives no date'
A ($null -eq (ConvertFrom-LapsFileTime -Value 2650467744000000000))    'a value past the FILETIME ceiling gives no date'
$known = [datetime]::SpecifyKind([datetime]'2026-06-01T12:00:00', [DateTimeKind]::Utc)
A ((ConvertFrom-LapsFileTime -Value $known.ToFileTimeUtc()) -eq $known)          'an Int64 round trips'
A ((ConvertFrom-LapsFileTime -Value ([string] $known.ToFileTimeUtc())) -eq $known) 'a string round trips, which is how some module versions return it'
A ((ConvertFrom-LapsFileTime -Value @($known.ToFileTimeUtc())) -eq $known)       'a single-element collection round trips'

"`nTelling an absent value from a malformed one"
A (-not (Test-LapsExpiryValuePresent -Value $null))        'no value is absent'
A (-not (Test-LapsExpiryValuePresent -Value ''))           'an empty string is absent'
A (-not (Test-LapsExpiryValuePresent -Value '  '))         'whitespace is absent'
A (-not (Test-LapsExpiryValuePresent -Value 0))            'zero is absent, because LAPS writes it before a password exists'
A (-not (Test-LapsExpiryValuePresent -Value '0'))          'and so is zero as a string'
A (-not (Test-LapsExpiryValuePresent -Value -1))           'a negative value is absent'
A (-not (Test-LapsExpiryValuePresent -Value @()))          'an empty collection is absent'
A (Test-LapsExpiryValuePresent -Value 'garbage')           'junk is present, so it can be counted as unreadable'
A (Test-LapsExpiryValuePresent -Value $known.ToFileTimeUtc()) 'a real FILETIME is present'
A (Test-LapsExpiryValuePresent -Value '99999999999999999999') 'a value too large for Int64 is present and therefore unreadable, not absent'

# ---------------------------------------------------------------------------
"`nThe password attributes are never requested"
# The point of the whole check. Run it through every path that queries the
# directory and assert the deny list never appears.
foreach ($case in @(
    @{ Label = 'no LAPS in the schema';  Windows = $false; Legacy = $false }
    @{ Label = 'Windows LAPS only';      Windows = $true;  Legacy = $false }
    @{ Label = 'legacy LAPS only';       Windows = $false; Legacy = $true  }
    @{ Label = 'both generations';       Windows = $true;  Legacy = $true  }
)) {
    Reset-Fixture -Windows:$case.Windows -Legacy:$case.Legacy
    $script:computers = @(
        (C 'WS01' -WindowsExpiry $future)
        (C 'WS02')
        (C 'WS03' -LegacyExpiry $stale)
    )
    $r = Run
    $leaked = @($script:asked | Where-Object { $PASSWORD_ATTRIBUTES -contains $_ })
    A ($leaked.Count -eq 0) "no password attribute requested with $($case.Label)"
    # Matched on whole attribute names. Every password attribute is a prefix
    # of an expiration attribute (ms-Mcs-AdmPwd of ms-Mcs-AdmPwdExpirationTime,
    # msLAPS-Password of msLAPS-PasswordExpirationTime), so a substring search
    # reports a leak on every correct run.
    $filterLeak = @($script:schemaFilters | Where-Object { $ff = $_; @($PASSWORD_ATTRIBUTES | Where-Object { $ff -match $BOUNDED[$_] }).Count -gt 0 })
    A ($filterLeak.Count -eq 0) "no password attribute named in a schema filter with $($case.Label)"
    if ($r) {
        $json = $r | ConvertTo-Json -Depth 12
        $inOutput = @($PASSWORD_ATTRIBUTES | Where-Object { $json -match $BOUNDED[$_] })
        A ($inOutput.Count -eq 0) "no password attribute name reaches the output with $($case.Label)"
    }
}

Reset-Fixture -Windows -Legacy
$script:computers = @( (C 'WS01') )
$r = Run
A ($r.evidence.propertiesRequested -contains $WINDOWS_EXPIRY) 'the expiration attribute is recorded as requested'
A (-not ($r.evidence.propertiesRequested | Where-Object { $PASSWORD_ATTRIBUTES -contains $_ })) 'and the recorded list holds no password attribute'
A ($r.evidence.note -match 'No password attribute is requested') 'the evidence states this in words a reader can check'

# ---------------------------------------------------------------------------
"`nNo AD-backed LAPS attribute is in the schema"
Reset-Fixture
$r = Run
A (@($r).Count -eq 1)                                  'one finding'
A ($r.checkId -ceq 'AD.ACCOUNT.LAPS_MISSING')          'check id exact'
A ($r.severity -eq 'High')                             'High, not Critical, because a missing control is not an active exposure'
A ($r.affectedObjectCount -eq 1)                       'one affected object'
A ($r.affectedObjects[0].objectClass -eq 'domainDNS')  'and it is the domain, not a computer'
A ($r.affectedObjects[0].name -eq 'auditlab.test')     'named by the domain'
A ($r.affectedObjects[0].distinguishedName -eq 'DC=auditlab,DC=test') 'with the default naming context as its dn'
A ($r.evidence.schemaExtended -eq $false)              'the evidence says the schema is not extended'
A ($r.evidence.computersExamined -eq 0)                'no computer was examined'
A ($r.evidence.note -match 'not enumerated')           'and explains why they were not'
A (@($r.evidence.generationsInSchema).Count -eq 0)     'no generation is listed'

Reset-Fixture
$script:computers = @( (C 'WS01'), (C 'WS02'), (C 'WS03') )
$r = Run
A ($r.evidence.computersExamined -eq 0)                'computers are not read even when the directory has them'
A (-not ($script:asked -contains 'userAccountControl')) 'and Get-ADComputer is never called'

# ---------------------------------------------------------------------------
"`nThe schema probe"
Reset-Fixture -Windows
Run | Out-Null
A ($script:lastServer -eq 'auditlab.test')             'the root DSE is read from the domain being scanned'
A (@($script:schemaFilters | Where-Object { $_ -match 'lDAPDisplayName' }).Count -eq 2) 'both generations are probed by lDAPDisplayName'

Reset-Fixture -Windows
$script:rootDse = [pscustomobject]@{ schemaNamingContext = ''; defaultNamingContext = 'DC=auditlab,DC=test' }
$threw = $false
try { Run | Out-Null } catch { $threw = $true }
A $threw                                               'a directory with no schema naming context fails rather than guessing'

# ---------------------------------------------------------------------------
"`nNothing to report"
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future), (C 'WS02' -WindowsExpiry $future) )
A ($null -eq (Run))                                    'every computer managed and current produces no finding'

Reset-Fixture -Legacy
$script:computers = @( (C 'WS01' -LegacyExpiry $future) )
A ($null -eq (Run))                                    'legacy LAPS alone is still managed'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $recent) )
A ($null -eq (Run))                                    'a password a little past its time is inside the grace'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future -AsString) )
A ($null -eq (Run))                                    'a FILETIME returned as a string is read the same way'

# ---------------------------------------------------------------------------
"`nA computer with no expiration time"
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future), (C 'WS02') )
$r = Run
A (@($r).Count -eq 1)                                  'one finding, not one per computer'
A ($r.severity -eq 'Medium')                           'Medium while some of the estate is managed'
A ($r.affectedObjectCount -eq 1)                       'only the unmanaged computer is named'
A ($r.affectedObjects[0].name -eq 'WS02$')             'by its sam account name'
A ($r.affectedObjects[0].attributes.issue -eq 'No AD-backed LAPS password found') 'the issue is named, and scoped to what was actually looked at'
A ($null -eq $r.affectedObjects[0].attributes.lapsGeneration)        'with no generation, because none manages it'
A ($null -eq $r.affectedObjects[0].attributes.passwordExpires)       'and no expiry'
A ($r.affectedObjects[0].attributes.detail -match 'organizational unit') 'the detail names a possible cause'
A ($r.affectedObjects[0].attributes.detail -match 'Possible reasons, none of which this check can confirm') 'and presents the causes as possibilities, not findings'
A ($r.affectedObjects[0].attributes.detail -match 'Entra')           'including a device managed through Entra, which leaves no AD trace'
A ($r.evidence.computersUnmanaged -eq 1)               'counted as unmanaged'
A ($r.evidence.computersManaged -eq 1)                 'and the managed one is counted too'
A ($r.evidence.computersExamined -eq 2)                'both were examined'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01'), (C 'WS02'), (C 'WS03') )
$r = Run
A ($r.severity -eq 'High')                             'High when the schema exists and nothing at all is managed'
A ($r.evidence.computersUnmanaged -eq 3)               'all three counted'

# ---------------------------------------------------------------------------
"`nA password that has fallen out of rotation"
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future), (C 'WS02' -WindowsExpiry $stale) )
$r = Run
A (@($r).Count -eq 1)                                  'reported'
A ($r.severity -eq 'Low')                              'Low: LAPS reached this machine once, which is a different problem from never'
A ($r.affectedObjects[0].attributes.issue -eq 'LAPS password expiration time has passed') 'the issue states the observation, not a diagnosis'
A ($r.affectedObjects[0].attributes.lapsGeneration -eq 'windows') 'the generation that was managing it is recorded'
A ($null -ne $r.affectedObjects[0].attributes.passwordExpires)    'with the date it expired'
A ($r.evidence.computersExpired -eq 1)                 'counted as expired'
A ($r.evidence.computersUnmanaged -eq 0)               'not as unmanaged'

# An expiration time in the past says the timestamp passed. It does not say
# why, and an offline machine with a perfectly healthy agent leaves exactly
# the same trace in the directory.
$detail = $r.affectedObjects[0].attributes.detail
A ($detail -match 'does not show the password having been rotated') 'the detail reports what the data does not show'
A ($detail -match 'passed \d+ day')                   'and anchors itself to the observed timestamp'
A ($detail -match 'this check cannot tell them apart') 'and says the causes cannot be separated'
A ($detail -match 'offline')                           'listing being offline as one possibility'
A ($detail -match 'policy-processing cycle')           'and awaiting policy processing as another'
A (-not ($detail -match 'The agent is not running,')) 'it does not assert that the agent is stopped'
A (-not ($detail -match 'has been removed\.'))        'nor that the managing policy was removed'
A ($detail -match 'may genuinely have stopped')       'the agent having stopped is offered as a possibility only'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $stale) )
$r = Run @{ ExpiredGraceDays = 365 }
A ($null -eq $r)                                       'a wide enough grace clears it'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $recent) )
$r = Run @{ ExpiredGraceDays = 0 }
A (@($r).Count -eq 1)                                  'a zero grace reports it'
A ($r.evidence.parametersUsed.expiredGraceDays -eq 0)  'and the grace used is recorded'

# ---------------------------------------------------------------------------
"`nSeverity is graded by the worst thing found"
Reset-Fixture -Windows
$script:computers = @( (C 'WS01'), (C 'WS02' -WindowsExpiry $stale) )
$r = Run
A ($r.severity -eq 'Medium')                           'unmanaged outranks overdue'
A ($r.affectedObjectCount -eq 2)                       'both are named'
A ($r.evidence.issueCount -eq 2)                       'and both counted'

# ---------------------------------------------------------------------------
"`nWhat is left out of scope"
Reset-Fixture -Windows
# A domain controller's local account is the restore mode account, which is a
# different thing with a different fix.
$script:computers = @( (C 'DC01' -Uac $UAC_SERVER), (C 'WS01' -WindowsExpiry $future) )
$r = Run
A ($null -eq $r)                                       'a domain controller with no LAPS value is not a finding'
Reset-Fixture -Windows
$script:computers = @( (C 'DC01' -Uac $UAC_SERVER), (C 'WS01') )
$r = Run
A ($r.evidence.domainControllersSkipped -eq 1)         'and is counted as skipped'
A ($r.evidence.computersExamined -eq 1)                'not as examined'
A (-not ($r.affectedObjects.name -contains 'DC01$'))   'and never appears as an affected object'

Reset-Fixture -Windows
$script:computers = @( (C 'OLD01' -Enabled $false), (C 'WS01' -WindowsExpiry $future) )
A ($null -eq (Run))                                    'a disabled computer is skipped by default'
Reset-Fixture -Windows
$script:computers = @( (C 'OLD01' -Enabled $false) )
$out = @(Run @{ IncludeDisabledComputers = $true })
# The only computer is unmanaged, so the no-readable-value ambiguity applies
# here too and a partial result comes back with the finding.
$finding = @($out | Where-Object { $_.PSObject.TypeNames -notcontains 'ADSecurityAudit.PartialResult' })
A ($finding.Count -eq 1)                                'and reported when asked for'
A ($finding[0].affectedObjects[0].attributes.enabled -eq $false) 'with its state recorded'

Reset-Fixture -Windows
$script:computers = @( (C 'APPLIANCE01'), (C 'WS01' -WindowsExpiry $future) )
A ($null -eq (Run @{ ExcludedComputerNames = @('APPLIANCE01$') })) 'an excused computer is dropped'
Reset-Fixture -Windows
$script:computers = @( (C 'APPLIANCE01'), (C 'WS01') )
$r = Run @{ ExcludedComputerNames = @('APPLIANCE01$') }
A ($r.evidence.excludedComputersSkipped -eq 1)         'and counted as excluded'
A ($r.evidence.parametersUsed.excludedComputerNames -contains 'APPLIANCE01$') 'with the exclusion recorded'

# ---------------------------------------------------------------------------
"`nA migration with both generations in the schema"
Reset-Fixture -Windows -Legacy
$script:computers = @( (C 'WS01' -WindowsExpiry $future -LegacyExpiry $stale) )
A ($null -eq (Run))                                    'Windows LAPS wins where both are set, so a stale legacy value is not a finding'

Reset-Fixture -Windows -Legacy
$script:computers = @( (C 'WS01' -WindowsExpiry $stale -LegacyExpiry $future) )
$r = Run
A (@($r).Count -eq 1)                                  'and an expired Windows value is reported even with a current legacy one'
A ($r.affectedObjects[0].attributes.lapsGeneration -eq 'both') 'with both recorded'

Reset-Fixture -Windows -Legacy
$script:computers = @( (C 'WS01') )
$r = Run
A (@($r.evidence.generationsInSchema).Count -eq 2)     'both generations are listed in the evidence'
A ($r.evidence.summary -match 'migration')             'and the summary says what that usually means'

Reset-Fixture -Legacy
$script:computers = @( (C 'WS01' -LegacyExpiry $stale) )
$r = Run
A ($r.affectedObjects[0].attributes.lapsGeneration -eq 'legacy') 'legacy alone is recorded as legacy'
A (-not ($r.evidence.propertiesRequested -contains $WINDOWS_EXPIRY)) 'and the attribute missing from the schema is not requested'

# ---------------------------------------------------------------------------
"`nAn expiration value that is present but unreadable"
# A value that cannot be read is evidence of nothing. Calling the computer
# unmanaged would invent a finding about a machine nobody read; calling it
# managed would hide one. It gets its own bucket and makes the result partial.
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -RawWindows 'garbage'), (C 'WS02' -WindowsExpiry $future) )
$out = @(Run)
$r = Find-Finding $out
A ($null -ne $r)                                       'reported'
A ($r.evidence.unreadableExpiryValues -eq 1)           'counted as unreadable'
A ($r.evidence.computersUnclassified -eq 1)            'and as unclassified'
A ($r.evidence.computersUnmanaged -eq 0)               'not as unmanaged, because an unreadable value is not an absent one'
A ($r.evidence.computersManaged -eq 1)                 'nor as managed'
$object = @($r.affectedObjects | Where-Object { $_.name -eq 'WS01$' })[0]
A ($object.attributes.issue -eq 'LAPS status could not be determined') 'the object says the status is unknown'
A ($object.attributes.detail -match 'could not be read as a time') 'and why'
A ($object.attributes.detail -match 'not counted as managed and not counted as unmanaged') 'and that it is in neither count'
A ($r.evidence.summary -match 'could not be classified either way') 'the summary says so too'
A (-not ($r.evidence.summary -match 'counted as unmanaged')) 'and no longer claims they are counted as unmanaged'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -RawWindows 0), (C 'WS02' -WindowsExpiry $future) )
$r = Find-Finding @(Run)
A ($r.evidence.unreadableExpiryValues -eq 0)           'a zero is absent rather than unreadable'
A ($r.evidence.computersUnclassified -eq 0)            'so it is not unclassified'
A ($r.evidence.computersUnmanaged -eq 1)               'and is unmanaged, which is Case D: a genuinely missing value'

# ---------------------------------------------------------------------------
"`nThe schema says LAPS exists and nothing answers"
# The ambiguity the third contract state was built for: no computer managed,
# or no read access to the attribute. Both look identical from here.
Reset-Fixture -Windows
$script:computers = @( (C 'WS01'), (C 'WS02') )
$out = @(Run)
A ($out.Count -eq 2)                                   'a finding and a partial result are both returned'
$finding = @($out | Where-Object { $_.PSObject.TypeNames -notcontains 'ADSecurityAudit.PartialResult' })
$partial = @($out | Where-Object { $_.PSObject.TypeNames -contains 'ADSecurityAudit.PartialResult' })
A ($finding.Count -eq 1)                               'exactly one finding'
A ($partial.Count -eq 1)                               'exactly one partial result'
A ($partial[0].checkId -ceq 'AD.ACCOUNT.LAPS_MISSING') 'the partial result carries the same check id'
A ($partial[0].reason -match 'lost read access')       'and names the other explanation'
A ($partial[0].reason -match [regex]::Escape($WINDOWS_EXPIRY)) 'naming the attribute to check'
A ($partial[0].reason -match 'more dangerous reading') 'and says which way the finding leans'
A ($finding[0].severity -eq 'High')                    'the finding is still reported rather than withheld'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01'), (C 'WS02' -WindowsExpiry $future) )
$out = @(Run)
A ($out.Count -eq 1)                                   'one readable value is enough to remove the ambiguity'
A (-not ($out[0].PSObject.TypeNames -contains 'ADSecurityAudit.PartialResult')) 'and what comes back is a finding'

Reset-Fixture
$out = @(Run)
A ($out.Count -eq 1)                                   'an unextended schema returns no partial result, because there is no ambiguity'

# ---------------------------------------------------------------------------
"`nWhen a partial result is produced, and when it is not"
# The case the first version of this check got wrong. It folded an unreadable
# value into the unmanaged count and only reported partial when nothing at all
# was readable, so a single malformed value in an otherwise healthy domain
# became a confident finding about a computer nobody had read.

# Case A: everything readable, so nothing is unresolved.
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future), (C 'WS02' -WindowsExpiry $stale), (C 'WS03' -WindowsExpiry $future) )
$out = @(Run)
A ((Find-Partials $out).Count -eq 0)                   'Case A: all values readable produces no partial result'
A ($null -ne (Find-Finding $out))                      'and the expired one is still reported'

# Case B: nothing readable at all. Two partial results, because two separate
# things are true: nothing could be classified, and nothing was readable.
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -RawWindows 'garbage'), (C 'WS02' -RawWindows 'also junk') )
$out = @(Run)
$partials = Find-Partials $out
$r = Find-Finding $out
A ($null -ne $r)                                       'Case B: a finding is still produced'
A ($partials.Count -eq 2)                              'with two partial results, because two separate things are true'
A (@($partials | Where-Object { $_.reason -match 'could not be read as a time' }).Count -eq 1) 'one says the computers could not be classified'
A (@($partials | Where-Object { $_.reason -match 'lost read access' }).Count -eq 1)            'the other says read access could also explain it'
A (@($partials | Where-Object { $_.checkId -cne 'AD.ACCOUNT.LAPS_MISSING' }).Count -eq 0)      'both carry the check id'
A ($r.evidence.computersUnclassified -eq 2)            'both are unclassified'
A ($r.evidence.computersUnmanaged -eq 0)               'and neither is called unmanaged'
A ($r.severity -eq 'Low')                              'severity is Low, because nothing was established about the estate'

# Case C: the mixed case. One bad value among good ones must still be partial.
Reset-Fixture -Windows
$script:computers = @(
    (C 'WS01' -WindowsExpiry $future)
    (C 'WS02' -RawWindows 'garbage')
    (C 'WS03' -WindowsExpiry $future)
)
$out = @(Run)
$partials = Find-Partials $out
$r = Find-Finding $out
A ($partials.Count -eq 1)                              'Case C: one unreadable value among readable ones is still partial'
A ($partials[0].reason -match 'WS02\$')                'and the partial result names the computer'
A ($partials[0].reason -notmatch 'lost read access')   'without claiming a permission problem, since other values were readable'
A ($partials[0].reason -match '1 of the 3 computer')   'with the counts stated'
A ($null -ne $r)                                       'a finding is produced'
A ($r.evidence.computersUnclassified -eq 1)            'one computer is unclassified'
A ($r.evidence.computersManaged -eq 2)                 'two are managed'
A ($r.evidence.computersUnmanaged -eq 0)               'and none is unmanaged'
A ($r.affectedObjectCount -eq 1)                       'only the unclassified computer is named'
A ($r.affectedObjects[0].name -eq 'WS02$')             'and it is the right one'

# Case E: a real finding must survive alongside an unclassifiable computer.
Reset-Fixture -Windows
$script:computers = @(
    (C 'WS01')                                   # genuinely no value: a real finding
    (C 'WS02' -RawWindows 'garbage')             # unreadable: makes the result partial
    (C 'WS03' -WindowsExpiry $stale)             # expired: another real finding
    (C 'WS04' -WindowsExpiry $future)            # managed
)
$out = @(Run)
$r = Find-Finding $out
A ((Find-Partials $out).Count -eq 1)                   'Case E: the unclassifiable computer makes the result partial'
A ($null -ne $r)                                       'and the finding survives'
A ($r.affectedObjectCount -eq 3)                       'all three reportable computers are named'
$names = @($r.affectedObjects.name | Sort-Object)
A ($names -contains 'WS01$')                           'the one with no value is kept'
A ($names -contains 'WS03$')                           'the expired one is kept'
A ($names -contains 'WS02$')                           'and the unreadable one is reported as unknown'
A (-not ($names -contains 'WS04$'))                    'while the managed one stays out'
$byName = @{}; foreach ($o in $r.affectedObjects) { $byName[$o.name] = $o }
A ($byName['WS01$'].attributes.issue -eq 'No AD-backed LAPS password found')     'each keeps its own issue: no value'
A ($byName['WS03$'].attributes.issue -eq 'LAPS password expiration time has passed') 'expired'
A ($byName['WS02$'].attributes.issue -eq 'LAPS status could not be determined')  'and unknown'
A ($r.severity -eq 'Medium')                           'severity reflects the unmanaged computer, not the unreadable one'

# The counts must partition the examined computers exactly, or a number in the
# report is either double-counted or lost.
A (($r.evidence.computersManaged + $r.evidence.computersUnmanaged + $r.evidence.computersExpired + $r.evidence.computersUnclassified) -eq $r.evidence.computersExamined) 'the four outcomes add up to what was examined'
A ($r.evidence.computersClassified -eq ($r.evidence.computersExamined - $r.evidence.computersUnclassified)) 'classified excludes the unclassified'
A ($r.evidence.readableExpiryValues -eq ($r.evidence.computersManaged + $r.evidence.computersExpired)) 'readable values equal managed plus expired'
A ($r.evidence.unreadableExpiryValues -eq $r.evidence.computersUnclassified) 'and unreadable values equal the unclassified computers'

# An unclassifiable computer on its own is still worth returning. Silence here
# would present a computer the check could not read as a clean result.
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future), (C 'WS02' -RawWindows 'garbage') )
$out = @(Run)
A ($null -ne (Find-Finding $out))                      'an unclassifiable computer alone still produces a finding'
A ((Find-Partials $out).Count -eq 1)                   'and a partial result'
A ((Find-Finding $out).severity -eq 'Low')             'at Low, because nothing was established about the estate'

# ---------------------------------------------------------------------------
"`nThe detection scope is stated, and conclusions stay inside it"
# Windows LAPS can back a password up to Microsoft Entra ID instead of Active
# Directory. Such a device writes nothing to its AD computer object, so it
# looks exactly like a device with no LAPS. The check must not report the
# second as proven when it cannot rule out the first.
Reset-Fixture
$r = Find-Finding @(Run)
A ($r.affectedObjects[0].attributes.issue -eq 'No AD-backed LAPS attributes in this domain') 'the issue is scoped to AD-backed LAPS'
A (-not ($r.affectedObjects[0].attributes.issue -match 'not installed')) 'and does not say LAPS is not installed'
A (-not ($r.evidence.summary -match 'LAPS is not installed')) 'nor does the summary'
A ($r.evidence.summary -match 'AD-backed LAPS attributes were not detected') 'which states what was actually established'
A ($r.evidence.summary -match 'Entra')                 'and names Entra-backed LAPS as undetermined'
A ($r.evidence.detectionScope -match 'AD-backed LAPS only') 'the scope is recorded as a field of its own'
A ($r.evidence.detectionScope -match 'Entra')          'naming Entra'
A ($r.evidence.detectionScope -match 'restore mode')   'and DSRM'
A ($r.evidence.limitation -match 'Microsoft Graph API') 'the limitation says what detecting Entra would need'
A ($r.evidence.limitation -match 'indistinguishable here') 'and that the two are indistinguishable from here'
A ($r.affectedObjects[0].attributes.detail -match 'not the same as saying the estate has no LAPS at all') 'the detail refuses the broader claim outright'
A (-not ($r.evidence.note -match 'unmanaged by definition')) 'and nothing claims every computer is unmanaged by definition'

# Both AD-backed generations are still detected, which is what the scoping
# must not have broken.
Reset-Fixture -Legacy
$script:computers = @( (C 'WS01' -LegacyExpiry $future) )
A ($null -eq (Run))                                    'legacy AD-backed LAPS is still detected as managing a computer'
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $future) )
A ($null -eq (Run))                                    'Windows AD-backed LAPS likewise'
Reset-Fixture -Windows -Legacy
$script:computers = @( (C 'WS01') )
$r = Find-Finding @(Run)
A ($r.evidence.detectionScope -match 'AD-backed LAPS only') 'and the scope is stated even when both are in the schema'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01') )
$r = Find-Finding @(Run)
A ($r.evidence.detectionScope -match 'AD-backed LAPS only') 'the scope is also stated on the per-computer path'
A ($r.evidence.summary -match 'Active Directory only') 'and the summary repeats it'

# ---------------------------------------------------------------------------
"`nDomain controllers and DSRM"
# The exclusion is deliberate: a domain controller's local account database
# holds the DSRM password, which Windows LAPS can manage separately and which
# this check does not audit.
Reset-Fixture -Windows
$script:computers = @( (C 'DC01' -Uac $UAC_SERVER -OperatingSystem 'Windows Server 2022 Datacenter'), (C 'WS01') )
$r = Find-Finding @(Run)
A ($r.evidence.domainControllersSkipped -eq 1)         'a domain controller is skipped'
A (-not ($r.affectedObjects.name -contains 'DC01$'))   'and never named'
A ($r.evidence.limitation -match 'does not audit directory services restore mode') 'the limitation says DSRM is not audited'
A ($r.evidence.limitation -match 'SERVER_TRUST_ACCOUNT') 'and how domain controllers are identified'

# The exclusion must catch domain controllers and nothing else. A member
# server carries WORKSTATION_TRUST_ACCOUNT, the same bit as a workstation, so
# excluding by operating system name would have swept it up with the rest.
Reset-Fixture -Windows
$script:computers = @(
    (C 'FILE01' -Uac $UAC_WORKSTATION -OperatingSystem 'Windows Server 2022 Standard')
    (C 'SQL01'  -Uac $UAC_WORKSTATION -OperatingSystem 'Windows Server 2019 Datacenter')
    (C 'WS01'   -Uac $UAC_WORKSTATION -OperatingSystem 'Windows 11 Enterprise')
)
$r = Find-Finding @(Run)
A ($r.evidence.domainControllersSkipped -eq 0)         'no member server is mistaken for a domain controller'
A ($r.evidence.computersExamined -eq 3)                'all three are examined'
A (@($r.affectedObjects.name | Sort-Object) -join ',' -eq 'FILE01$,SQL01$,WS01$') 'and all three are reported'

# ---------------------------------------------------------------------------
Reset-Fixture -Windows
$script:computers = @( (C 'WS01'), (C 'DC01' -Uac $UAC_SERVER), (C 'OLD01' -Enabled $false) )
$r = @(Run)[0]
A ($r.evidence.computersTotal -eq 3)                   'every computer object is counted'
A ($r.evidence.computersExamined -eq 1)                'only the eligible one is examined'
A (($r.evidence.computersUnmanaged + $r.evidence.computersExpired + $r.evidence.computersManaged) -eq $r.evidence.computersExamined) 'and the three outcomes add up to what was examined'
A ($r.evidence.query -match 'Get-ADComputer')          'the query is recorded'
A ($r.evidence.limitation -match 'cannot see whether these local administrator passwords are in fact identical') 'the limitation says what it cannot prove'
A ($r.evidence.limitation -match 'directory services restore mode') 'and that DSRM passwords are out of scope'
A ($r.evidence.limitation -match 'Microsoft Graph API')            'and why Entra-backed LAPS is not examined'
A ($r.evidence.note -match 'add up to computersExamined')          'the note explains how the counts relate'

# ---------------------------------------------------------------------------
"`nJSON round trip"
Reset-Fixture -Windows
$script:computers = @( (C 'WS01' -WindowsExpiry $stale -LastLogon ([datetime]'2026-10-01T08:00:00')), (C 'WS02' -WindowsExpiry $future) )
# Asserted against the JSON text, not against what ConvertFrom-Json hands
# back. PowerShell 7 parses an ISO-8601 string into a DateTime on the way in,
# so a regex over the deserialized object tests the deserializer rather than
# the contract, and would behave differently on 5.1. The dashboard reads the
# text, so the text is what this checks.
$json = (@(Run)[0]) | ConvertTo-Json -Depth 12
$back = $json | ConvertFrom-Json
A ($back.checkId -ceq 'AD.ACCOUNT.LAPS_MISSING')       'survives ConvertTo-Json'
A ($json -match '"passwordExpires":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"') 'with the expiry as a UTC contract timestamp'
A ($json -match '"lastLogonDate":\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"')   'and the last logon likewise'

Reset-Fixture -Windows
$script:computers = @( (C 'WS01') )
$json = (@(Run)[0]) | ConvertTo-Json -Depth 12
A ($json -match '"passwordExpires":\s*null') 'an absent expiry stays null rather than becoming an empty string'

# ---------------------------------------------------------------------------
"`nError propagation"
function Get-ADRootDSE { param($Server, $ErrorAction) throw 'Access is denied' }
$threw = $false
try { Run | Out-Null } catch { $threw = $true }
A $threw                                               'a root DSE failure reaches the caller rather than reading as no LAPS'

"`n$script:p passed, $script:f failed"
if ($script:f) { exit 1 }
