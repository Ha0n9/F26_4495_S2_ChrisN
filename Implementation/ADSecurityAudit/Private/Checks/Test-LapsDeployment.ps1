function ConvertFrom-LapsFileTime {
    <#
    .SYNOPSIS
        Turns a LAPS expiration attribute into a UTC DateTime, or $null when
        the value is absent or cannot be read as a time.

    .DESCRIPTION
        Both generations of LAPS store the expiration time as a Windows
        FILETIME: the number of 100-nanosecond intervals since 1601. The value
        arrives from the directory as a string of digits in some module
        versions and as an Int64 in others, so both are handled.

        Three values are not times and are reported as such rather than
        guessed at: absent, zero, and anything outside the range FILETIME can
        express. The last one matters because [datetime]::FromFileTimeUtc
        throws on an out-of-range value, and a throw here would fail the whole
        check over one malformed attribute on one computer. The caller counts
        what could not be parsed and says so in the evidence, which is the
        difference between a known gap and a silent one.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([AllowNull()] $Value)

    if ($null -eq $Value) { return $null }

    # An attribute can come back as a single-element collection.
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $Value = @($Value) | Where-Object { $null -ne $_ } | Select-Object -First 1
        if ($null -eq $Value) { return $null }
    }

    $text = ([string] $Value).Trim()
    if (-not $text) { return $null }

    $ticks = [int64] 0
    if (-not [int64]::TryParse($text, [ref] $ticks)) { return $null }

    # Zero is what LAPS writes when there is no password yet. It is not a
    # date in 1601.
    if ($ticks -le 0) { return $null }

    # The documented upper bound of FILETIME, which is 31 December 9999.
    if ($ticks -gt 2650467743999999999) { return $null }

    try   { return [datetime]::FromFileTimeUtc($ticks) }
    catch { return $null }
}


function Test-LapsExpiryValuePresent {
    <#
    .SYNOPSIS
        Says whether a LAPS expiration attribute holds a value at all, as
        distinct from holding one that cannot be read as a time.

    .DESCRIPTION
        The caller needs three outcomes, not two: no value, a value that is a
        time, and a value that is not. Only the third is a sign that something
        is wrong, and it is counted and reported separately, so the line
        between absent and malformed has to be drawn in one place.

        Zero sits on that line. LAPS writes zero when the attribute exists but
        no password has been set yet, so zero means absent, not malformed.
        Counting it as malformed would put a number in the report claiming
        the directory holds corrupt data when it holds a perfectly ordinary
        initial state.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Value)

    if ($null -eq $Value) { return $false }

    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $Value = @($Value) | Where-Object { $null -ne $_ } | Select-Object -First 1
        if ($null -eq $Value) { return $false }
    }

    $text = ([string] $Value).Trim()
    if (-not $text) { return $false }

    $ticks = [int64] 0
    if ([int64]::TryParse($text, [ref] $ticks) -and $ticks -le 0) { return $false }

    return $true
}


function Test-LapsDeployment {
    <#
    .SYNOPSIS
        Reports whether the local administrator password of each domain-joined
        computer is being backed up to Active Directory and rotated by LAPS.

    .DESCRIPTION
        Every Windows computer has a local administrator account that is not a
        domain account and is not governed by the domain password policy. When
        those passwords are set from an image, a build script or a technician's
        habit, they end up identical across the estate. One of them read from
        one machine is then a working local administrator credential on every
        machine, which is the ordinary way an intruder turns a single
        workstation into the whole network. LAPS exists to make each of those
        passwords different, random, and rotated on a schedule.

        This check reports the absence of that control. It is the only check in
        the module that reports something missing rather than something
        present, and what follows is mostly about the limits that shape
        imposes, because a check that reports an absence can be wrong in a way
        a check that reports a presence cannot: it can mistake "I cannot see
        it" for "it is not there".

        WHAT THIS CHECK CAN SEE, AND WHAT IT CANNOT

        It reads Active Directory and nothing else, so every conclusion it
        draws is about AD-backed LAPS. Windows LAPS can be configured to back
        passwords up to Microsoft Entra ID instead of to Active Directory, and
        a device managed that way writes nothing to its AD computer object. To
        such a device this check is blind: it looks exactly like a device with
        no LAPS at all. Nothing in the directory distinguishes the two.

        So the absence of an AD expiration attribute is never reported as
        proof that a computer has no LAPS protection. The findings say that no
        AD-backed LAPS data was found, which is what was actually established,
        and the evidence names Entra-backed LAPS as a thing this check does
        not examine. Detecting it would need the Microsoft Graph API, an
        application registration and directory permissions in Entra, none of
        which this project has, and a half-built version of that would be
        worse than an honest gap. It is recorded as a limitation instead.

        Directory services restore mode is out of scope too. Windows LAPS can
        manage and back up the DSRM password on a domain controller, which is
        a genuinely different thing from a member computer's local
        administrator account: a different account, a different attribute, and
        a different remediation. This check does not audit it. Domain
        controllers are therefore excluded rather than reported, and the
        evidence says so, so that the output is not read as covering every
        account type on every domain-joined system. DSRM auditing belongs in a
        check of its own.

        It also cannot confirm the harm. Whether those local passwords are
        actually identical is not in the directory, and a domain with no
        AD-backed LAPS might use another password manager, or have the local
        administrator account disabled everywhere. The finding says the
        control was not found, not that the estate is compromised.

        THE PASSWORD IS NEVER REQUESTED

        Not read, not decrypted, not counted, not named in a query. The
        property list passed to the directory is built from named constants
        that hold only the expiration attributes, the evidence records exactly
        which properties were asked for, and a test fails if any password
        attribute of either generation appears in any query this check makes.
        The reason is not only that an ordinary account cannot read them. It
        is that a tool which asks for every local administrator password in
        the domain is a tool that must be trusted with them, and this one is
        designed to need no such trust.

        FOUR STATES, BECAUSE THE DIFFERENCE DECIDES WHAT TO DO NEXT

          No AD-backed LAPS attribute is in the schema. Neither generation has
          ever extended this domain, so there is no AD-backed LAPS deployment
          to configure or repair. One finding describes the domain and the
          computers are not enumerated, because listing every computer as
          lacking something the domain cannot provide adds length without
          adding information.

          The schema is extended and a computer has no expiration value. The
          AD-backed infrastructure exists and this machine is outside it. The
          actionable case, and the usual causes are a policy that does not
          reach its organizational unit or an agent that was never installed.

          The expiration value is readable and in the past. The recorded time
          has passed and the available data does not show the password having
          been rotated since.

          The expiration value is present but cannot be read as a time. This
          computer cannot be classified at all, and it is reported as such
          rather than folded into any of the above.

        The fourth state is the one worth dwelling on. An unreadable value is
        not evidence of anything: the computer may be perfectly well managed
        by an agent whose attribute this check failed to parse. Calling it
        unmanaged would invent a finding; calling it managed would hide one.
        It gets its own bucket, its own wording, and it does not contribute to
        the managed or unmanaged counts, so the counts that do appear in the
        report are counts of computers this check actually classified.

        WHEN THE RESULT IS PARTIAL RATHER THAN CLEAN

        Two conditions, reported separately because they are separate facts
        and the dashboard keeps every reason it is given:

          Any computer could not be classified. Even one unreadable value
          among a hundred readable ones makes the result partial, because the
          findings describe the computers that were classified and say nothing
          about that one. A result that quietly omitted it would present a
          known gap as a complete answer.

          No computer returned a readable expiration value at all. Two
          explanations look identical from here: nothing is managed, or this
          audit account has lost read access to the expiration attribute,
          which happens when the default permission on it is tightened. The
          finding is still reported, because an estate with nothing managed is
          the more dangerous reading and should not be withheld, and the
          partial result names the other explanation and how to settle it.

        Both generations are recognised. Legacy Microsoft LAPS writes
        ms-Mcs-AdmPwdExpirationTime; Windows LAPS writes
        msLAPS-PasswordExpirationTime. A domain part way through a migration
        has both in the schema and computers on either one, so each computer
        records which generation manages it, and a computer managed by either
        is not reported. Asking the directory for an attribute that is not in
        the schema is an error, so the property list is assembled from what
        the schema probe actually found rather than from both names hopefully.

    .PARAMETER DomainName
        DNS name of the domain being scanned.

    .PARAMETER ExpiredGraceDays
        How far past its expiration time a password may be before the computer
        is reported. The agent rotates on a schedule rather than at the exact
        moment of expiry, so a timestamp a little in the past is normal
        operation. Default 7.

    .PARAMETER IncludeDisabledComputers
        Whether disabled computer accounts are reported. Off by default: a
        disabled account cannot be used to join the domain and the machine is
        usually gone. Kept as an option because a machine that still exists
        and still has that local password is still a machine on the network.

    .PARAMETER ExcludedComputerNames
        SAM account names never reported. The escape hatch for machines an
        organisation has assessed, such as appliances that are domain-joined
        but cannot run the agent. Computer account names end in a dollar sign.

    .OUTPUTS
        One finding, or nothing when every eligible computer is managed and
        current. A partial result may accompany the finding.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $DomainName,

        [ValidateRange(0, 3650)]
        [int] $ExpiredGraceDays = 7,

        [bool]     $IncludeDisabledComputers = $false,
        [string[]] $ExcludedComputerNames    = @()
    )

    $UAC_SERVER_TRUST_ACCOUNT = 0x2000      # a writable domain controller

    # The attributes this check reads. Expiration times only. The password
    # attributes of both generations are deliberately absent and must stay
    # absent: ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword,
    # msLAPS-EncryptedPasswordHistory, msLAPS-EncryptedDSRMPassword and
    # msLAPS-EncryptedDSRMPasswordHistory. See the description, and
    # Tests/verify-laps-check.ps1, which fails if any of them appears in a
    # query this check makes.
    #
    # The two attributes below are the readable ones by design, which is why
    # this check works from an ordinary account. Microsoft's schema reference
    # gives msLAPS-PasswordExpirationTime searchFlags of 0, while every
    # password attribute carries 904, and the fCONFIDENTIAL bit in that value
    # is what keeps the passwords out of reach.
    $LEGACY_EXPIRY  = 'ms-Mcs-AdmPwdExpirationTime'
    $WINDOWS_EXPIRY = 'msLAPS-PasswordExpirationTime'

    # Whether each generation is in the schema. Read from the schema naming
    # context, which an ordinary domain user can read, rather than inferred
    # from whether any computer happens to have a value.
    $rootDse  = Get-ADRootDSE -Server $DomainName -ErrorAction Stop
    $schemaNC = [string] $rootDse.schemaNamingContext
    if (-not $schemaNC) {
        throw "The directory did not return a schema naming context for $DomainName, so whether LAPS is installed cannot be established."
    }

    $legacyInSchema = @(Get-ADObject -SearchBase $schemaNC `
        -LDAPFilter "(lDAPDisplayName=$LEGACY_EXPIRY)" `
        -Server $DomainName -ErrorAction Stop).Count -gt 0

    $windowsInSchema = @(Get-ADObject -SearchBase $schemaNC `
        -LDAPFilter "(lDAPDisplayName=$WINDOWS_EXPIRY)" `
        -Server $DomainName -ErrorAction Stop).Count -gt 0

    $generationsInSchema = @(
        if ($windowsInSchema) { 'Windows LAPS' }
        if ($legacyInSchema)  { 'legacy Microsoft LAPS' }
    )

    # -----------------------------------------------------------------------
    # Neither generation is installed. One finding about the domain, and the
    # computers are not enumerated.
    # -----------------------------------------------------------------------
    if (-not $legacyInSchema -and -not $windowsInSchema) {
        $affected = New-AffectedObject -Name $DomainName `
            -ObjectClass 'domainDNS' `
            -DistinguishedName ([string] $rootDse.defaultNamingContext) `
            -Attributes @{
                issue                  = 'No AD-backed LAPS attributes in this domain'
                detail                 = 'Neither the Windows LAPS nor the legacy Microsoft LAPS expiration attribute exists in this domain''s schema, so no computer here is backing up a local administrator password to Active Directory through LAPS. This is not the same as saying the estate has no LAPS at all: Windows LAPS can be configured to back passwords up to Microsoft Entra ID instead, and a device managed that way writes nothing to its Active Directory computer object. This check reads Active Directory only, so it cannot tell a domain with no LAPS from one whose devices are managed through Entra.'
                windowsLapsInSchema    = $false
                legacyLapsInSchema     = $false
                computersExamined      = 0
            }

        return New-AuditFinding -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
            -Severity 'High' `
            -DomainName $DomainName `
            -AffectedObjects @($affected) `
            -Evidence @{
                summary                 = 'AD-backed LAPS attributes were not detected in this domain. Neither the Windows LAPS nor the legacy Microsoft LAPS expiration attribute is present in the schema, so no local administrator password here is being backed up to Active Directory by LAPS. This check does not determine whether devices use Microsoft Entra-backed LAPS instead, and reads Active Directory only.'
                detectionScope          = 'AD-backed LAPS only. Microsoft Entra-backed LAPS is not examined, and directory services restore mode passwords on domain controllers are not audited.'
                schemaExtended          = $false
                issueCount              = 1
                computersTotal          = 0
                computersExamined       = 0
                computersUnmanaged      = 0
                computersExpired        = 0
                computersManaged        = 0
                computersUnclassified   = 0
                domainControllersSkipped = 0
                readableExpiryValues    = 0
                unreadableExpiryValues  = 0
                generationsInSchema     = @()
                parametersUsed          = @{
                    expiredGraceDays         = $ExpiredGraceDays
                    includeDisabledComputers = $IncludeDisabledComputers
                    excludedComputerNames    = $ExcludedComputerNames
                }
                propertiesRequested     = @('schema: lDAPDisplayName only')
                query                   = "Get-ADRootDSE, then Get-ADObject against the schema naming context for lDAPDisplayName '$WINDOWS_EXPIRY' and '$LEGACY_EXPIRY'"
                note                    = 'The computers were not enumerated. With neither attribute in the schema, no computer in the domain can hold an AD-backed LAPS expiration value, so reading every computer object would confirm what the schema already settled.'
                limitation              = 'This check reports only what Active Directory shows. It does not examine Microsoft Entra-backed LAPS, which would require the Microsoft Graph API and directory permissions this project does not have, so a device whose password is backed up to Entra is indistinguishable here from one with no LAPS at all. It does not audit directory services restore mode passwords on domain controllers, which Windows LAPS can manage separately. And it cannot see whether these local administrator passwords are in fact identical across the estate, whether another password manager covers them, or whether the local administrator account has been disabled. Each of those is a manual confirmation.'
            }
    }

    # -----------------------------------------------------------------------
    # The schema is extended. Examine the computers.
    #
    # Every computer object is read, rather than filtering server-side for the
    # ones missing the attribute, because the counts that make the finding
    # meaningful (how many are managed, how many are not) need both halves.
    # This is the one check in the module that reads every computer in the
    # domain, and on a large estate it is the slowest.
    # -----------------------------------------------------------------------
    $expiryProperties = @(
        if ($windowsInSchema) { $WINDOWS_EXPIRY }
        if ($legacyInSchema)  { $LEGACY_EXPIRY }
    )
    $properties = @('userAccountControl', 'operatingSystem', 'lastLogonDate') + $expiryProperties

    $computers = @(Get-ADComputer -Filter * -Properties $properties -Server $DomainName -ErrorAction Stop)

    $unmanaged         = [System.Collections.Generic.List[object]]::new()
    $expired           = [System.Collections.Generic.List[object]]::new()
    # Computers whose expiration value is present but unreadable. Kept apart
    # from every other bucket: an unreadable value is not evidence that the
    # computer is unmanaged, and counting it as such would invent a finding.
    $unclassified      = [System.Collections.Generic.List[object]]::new()
    $managedCount      = 0
    $domainControllers = 0
    $disabledSkipped   = 0
    $excludedSkipped   = 0
    $unreadableExpiry  = 0
    $readableExpiry    = 0

    $now      = (Get-Date).ToUniversalTime()
    $cutoff   = $now.AddDays(-$ExpiredGraceDays)
    $examined = 0

    foreach ($computer in $computers) {
        $uac = [int] $computer.userAccountControl

        if (($uac -band $UAC_SERVER_TRUST_ACCOUNT) -ne 0) {
            $domainControllers++
            Write-Verbose "Skipping domain controller $($computer.SamAccountName)."
            continue
        }

        if ($computer.SamAccountName -and ($ExcludedComputerNames -contains $computer.SamAccountName)) {
            $excludedSkipped++
            continue
        }

        $enabled = [bool] $computer.Enabled
        if (-not $IncludeDisabledComputers -and -not $enabled) {
            $disabledSkipped++
            continue
        }

        $examined++

        # Raw values are distinguished from unparsable ones. A value that is
        # present but cannot be read as a time is not the same as no value,
        # and treating it as absent would report a managed machine as
        # unmanaged.
        $windowsRaw = if ($windowsInSchema) { $computer.$WINDOWS_EXPIRY } else { $null }
        $legacyRaw  = if ($legacyInSchema)  { $computer.$LEGACY_EXPIRY }  else { $null }

        $windowsExpiry = ConvertFrom-LapsFileTime -Value $windowsRaw
        $legacyExpiry  = ConvertFrom-LapsFileTime -Value $legacyRaw

        $hadRawValue    = (Test-LapsExpiryValuePresent -Value $windowsRaw) -or (Test-LapsExpiryValuePresent -Value $legacyRaw)
        $hasParsedValue = $null -ne $windowsExpiry -or $null -ne $legacyExpiry

        if ($hadRawValue -and -not $hasParsedValue) { $unreadableExpiry++ }
        if ($hasParsedValue) { $readableExpiry++ }

        # Windows LAPS wins where both are set. A migrated machine keeps the
        # legacy attribute behind it, and the newer agent is the one rotating.
        $generation =
            if     ($null -ne $windowsExpiry -and $null -ne $legacyExpiry) { 'both' }
            elseif ($null -ne $windowsExpiry)                              { 'windows' }
            elseif ($null -ne $legacyExpiry)                               { 'legacy' }
            else                                                           { $null }

        $expiry =
            if     ($null -ne $windowsExpiry) { $windowsExpiry }
            elseif ($null -ne $legacyExpiry)  { $legacyExpiry }
            else                              { $null }

        $record = [pscustomobject]@{
            Computer   = $computer
            Enabled    = $enabled
            Generation = $generation
            Expiry     = $expiry
            Unreadable = ($hadRawValue -and -not $hasParsedValue)
        }

        # Four outcomes, each exclusive, so every examined computer lands in
        # exactly one and the counts in the evidence add up.
        #
        # The unreadable case is tested first and deliberately. It is the one
        # state where this check does not know what it is looking at, and
        # falling through to the "no expiry" branch below is exactly the bug
        # this ordering prevents: the computer has a value, so it is not
        # unmanaged, and the value cannot be read, so it is not managed either.
        if ($record.Unreadable) {
            $unclassified.Add($record)
        }
        elseif ($null -eq $expiry) {
            $unmanaged.Add($record)
        }
        elseif ($expiry -lt $cutoff) {
            $expired.Add($record)
        }
        else {
            $managedCount++
        }
    }

    # An unclassified computer is a reportable outcome in its own right, so it
    # keeps the finding alive even when nothing else was found. Returning
    # nothing here would present a computer this check could not read as a
    # clean result.
    if ($unmanaged.Count -eq 0 -and $expired.Count -eq 0 -and $unclassified.Count -eq 0) { return }

    $affectedObjects = [System.Collections.Generic.List[object]]::new()

    foreach ($record in $unmanaged) {
        $affectedObjects.Add((New-AffectedObject -Name $record.Computer.SamAccountName `
            -ObjectClass 'computer' `
            -DistinguishedName $record.Computer.DistinguishedName `
            -Attributes @{
                issue           = 'No AD-backed LAPS password found'
                operatingSystem = if ($record.Computer.OperatingSystem) { [string] $record.Computer.OperatingSystem } else { $null }
                lastLogonDate   = (ConvertTo-AuditTimestamp -Value $record.Computer.LastLogonDate)
                enabled         = $record.Enabled
                lapsGeneration  = $null
                passwordExpires = $null
                detail          = 'The AD-backed LAPS schema exists in this domain and this computer object holds no expiration value, so nothing here shows its local administrator password being backed up to Active Directory by LAPS. Possible reasons, none of which this check can confirm: a policy that does not reach this computer''s organizational unit, an agent that was never installed, or a device configured to back its password up to Microsoft Entra ID instead, which leaves no trace on the Active Directory object.'
            }))
    }

    foreach ($record in $expired) {
        $daysPast = [int] ($now - $record.Expiry).TotalDays

        $affectedObjects.Add((New-AffectedObject -Name $record.Computer.SamAccountName `
            -ObjectClass 'computer' `
            -DistinguishedName $record.Computer.DistinguishedName `
            -Attributes @{
                issue           = 'LAPS password expiration time has passed'
                operatingSystem = if ($record.Computer.OperatingSystem) { [string] $record.Computer.OperatingSystem } else { $null }
                lastLogonDate   = (ConvertTo-AuditTimestamp -Value $record.Computer.LastLogonDate)
                enabled         = $record.Enabled
                lapsGeneration  = $record.Generation
                passwordExpires = (ConvertTo-AuditTimestamp -Value $record.Expiry)
                # Reports the timestamp and what follows from it, and nothing
                # else. An expiration time in the past does not establish why:
                # the agent could be running perfectly on a machine that has
                # been switched off, and Active Directory would look the same.
                detail          = ('The expiration time recorded on this computer object passed {0} day(s) ago, beyond the {1} day grace allowed here. The available Active Directory data does not show the password having been rotated since. Several things would leave this same trace and this check cannot tell them apart: the device may have been offline, unable to reach a domain controller, or still waiting for its next policy-processing cycle, the rotation may not have completed, or the agent or policy may genuinely have stopped managing it. If the password has not in fact been rotated, the one in place is at least as old as that timestamp.' -f $daysPast, $ExpiredGraceDays)
            }))
    }

    foreach ($record in $unclassified) {
        $affectedObjects.Add((New-AffectedObject -Name $record.Computer.SamAccountName `
            -ObjectClass 'computer' `
            -DistinguishedName $record.Computer.DistinguishedName `
            -Attributes @{
                issue           = 'LAPS status could not be determined'
                operatingSystem = if ($record.Computer.OperatingSystem) { [string] $record.Computer.OperatingSystem } else { $null }
                lastLogonDate   = (ConvertTo-AuditTimestamp -Value $record.Computer.LastLogonDate)
                enabled         = $record.Enabled
                lapsGeneration  = $null
                passwordExpires = $null
                detail          = 'This computer object holds an AD-backed LAPS expiration value that could not be read as a time, so this check cannot say whether LAPS is managing it. It is not counted as managed and not counted as unmanaged, because an unreadable value is evidence of neither. This computer needs checking by hand, and the whole result is reported as partial because of it.'
            }))
    }

    # Severity by the worst thing found, as the other multi-issue checks do.
    #
    # Nothing here is Critical. A missing control is not an active exposure,
    # and this check cannot see whether the local passwords are actually
    # shared, which is the thing that would make it one.
    #
    # High is reserved for the case where every computer this check managed to
    # classify has no AD-backed LAPS value, which in practice is an estate
    # without AD-backed LAPS. Because an unclassified computer is no longer
    # counted as unmanaged, the equality below can only hold when nothing was
    # unclassified, so the grade can never claim the whole estate on the
    # strength of a partial reading.
    #
    # An unclassified computer alone is Low. It is a gap in the audit rather
    # than a finding about the estate, and the partial result is what carries
    # its weight.
    $severity =
        if     ($examined -gt 0 -and $unmanaged.Count -eq $examined) { 'High' }
        elseif ($unmanaged.Count -gt 0)                             { 'Medium' }
        else                                                        { 'Low' }

    $classified = $unmanaged.Count + $expired.Count + $managedCount

    $summary = '{0} of {1} classified computer(s) show no current AD-backed LAPS password.' -f ($unmanaged.Count + $expired.Count), $classified
    if ($unmanaged.Count -gt 0) {
        $summary += ' {0} hold no AD-backed LAPS expiration value at all.' -f $unmanaged.Count
    }
    if ($expired.Count -gt 0) {
        $summary += ' {0} hold an expiration time that has passed, with no sign in Active Directory of a rotation since.' -f $expired.Count
    }
    if ($generationsInSchema.Count -gt 1) {
        $summary += ' Both generations of LAPS are present in the schema, which usually means a migration in progress.'
    }
    if ($unclassified.Count -gt 0) {
        $summary += ' A further {0} computer(s) hold an expiration value that could not be read as a time and could not be classified either way, so this result is partial.' -f $unclassified.Count
    }
    $summary += ' This check reads Active Directory only, so it does not establish whether any of these devices use Microsoft Entra-backed LAPS instead.'

    $finding = New-AuditFinding -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
        -Severity $severity `
        -DomainName $DomainName `
        -AffectedObjects @($affectedObjects) `
        -Evidence @{
            summary                  = $summary
            detectionScope           = 'AD-backed LAPS only. Microsoft Entra-backed LAPS is not examined, and directory services restore mode passwords on domain controllers are not audited.'
            schemaExtended           = $true
            issueCount               = $unmanaged.Count + $expired.Count + $unclassified.Count
            computersTotal           = $computers.Count
            computersExamined        = $examined
            computersClassified      = $classified
            computersUnmanaged       = $unmanaged.Count
            computersExpired         = $expired.Count
            computersManaged         = $managedCount
            computersUnclassified    = $unclassified.Count
            domainControllersSkipped = $domainControllers
            disabledComputersSkipped = $disabledSkipped
            excludedComputersSkipped = $excludedSkipped
            readableExpiryValues     = $readableExpiry
            unreadableExpiryValues   = $unreadableExpiry
            generationsInSchema      = $generationsInSchema
            parametersUsed           = @{
                expiredGraceDays         = $ExpiredGraceDays
                includeDisabledComputers = $IncludeDisabledComputers
                excludedComputerNames    = $ExcludedComputerNames
            }
            propertiesRequested      = $properties
            query                    = "Get-ADComputer -Filter * -Properties $($properties -join ',')"
            note                     = 'Every examined computer falls into exactly one of four outcomes, so computersManaged, computersUnmanaged, computersExpired and computersUnclassified add up to computersExamined. computersClassified leaves the unclassified ones out, and is the denominator the summary uses, because a rate over computers this check could not read would be a rate over nothing. readableExpiryValues counts the computers whose expiration value parsed, so it equals computersManaged plus computersExpired; unreadableExpiryValues counts those whose value was present and did not, so it equals computersUnclassified. No password attribute is requested anywhere: only the expiration attributes are read, which is why propertiesRequested is recorded here and can be audited.'
            limitation               = 'This check reports only what Active Directory shows. It does not examine Microsoft Entra-backed LAPS, which would require the Microsoft Graph API and directory permissions this project does not have, so a computer reported as holding no AD-backed LAPS value may be managed through Entra and look identical here. It does not audit directory services restore mode passwords, which Windows LAPS can manage on domain controllers separately and which is why domain controllers are excluded by the SERVER_TRUST_ACCOUNT bit rather than reported. An expiration time in the past is reported as a timestamp that has passed and not as a diagnosis, because an offline device, one that cannot reach a domain controller, and one whose agent has genuinely stopped all look the same from here. And it cannot see whether these local administrator passwords are in fact identical, whether another password manager covers them, or whether the local administrator account has been disabled.'
        }

    # Partial results. Two conditions, each its own result, because they are
    # separate facts. The dashboard keeps every reason it is given for a check
    # and joins them, so two is not a presentation problem.
    $partialResults = [System.Collections.Generic.List[object]]::new()

    # Any computer that could not be classified. Even one among many, which is
    # the case the earlier version of this check missed: it folded unreadable
    # values into the unmanaged count and only reported partial when nothing
    # at all was readable, so a single malformed value in a healthy domain
    # became a confident finding about a computer nobody had read.
    if ($unclassified.Count -gt 0) {
        $names = @($unclassified | ForEach-Object { $_.Computer.SamAccountName } | Where-Object { $_ } | Sort-Object)
        $shown = if ($names.Count -gt 10) { ($names[0..9] -join ', ') + ", and $($names.Count - 10) more" } else { $names -join ', ' }
        $partialResults.Add((New-AuditPartialResult -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
            -Reason ("$($unclassified.Count) of the $examined computer(s) examined hold an expiration value that could not be read as a time, so they are neither managed nor unmanaged as far as this check can tell: $shown. The findings cover the $classified computer(s) that were classified and say nothing about these. Read the expiration attribute on one of them by hand to see what the value actually is.")))
    }

    # Nothing readable anywhere, which has a second explanation the finding
    # cannot rule out.
    if ($readableExpiry -eq 0 -and $examined -gt 0) {
        $partialResults.Add((New-AuditPartialResult -CheckId 'AD.ACCOUNT.LAPS_MISSING' `
            -Reason ("The AD-backed LAPS schema is present and not one of the $examined computer(s) examined returned a readable expiration value. Two things look identical from here: no computer is managed, or this audit account has lost read access to $($expiryProperties -join ' and '). The finding above assumes the first, which is the more dangerous reading. To settle it, read the expiration attribute on one computer known to be managed, as an account that is allowed to.")))
    }

    if ($partialResults.Count -gt 0) {
        return @(@($finding) + $partialResults.ToArray())
    }

    return $finding
}
