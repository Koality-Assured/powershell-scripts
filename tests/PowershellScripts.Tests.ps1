Describe "Koality Assured PowerShell Scripts Validation Suite" {
    BeforeDiscovery {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        $discoveredScripts = @(
            Get-ChildItem -Path $repoRoot -Recurse -Filter "*.ps1" |
                Where-Object { $_.FullName -notmatch 'Tests\.ps1$' } |
                ForEach-Object {
                    @{
                        Name     = $_.Name
                        FullName = $_.FullName
                    }
                }
        )

        $expectedScripts = @(
            "ActiveDirectory\Manage-ADComputer.ps1",
            "ActiveDirectory\Test-DCSyncReplicationRights.ps1",
            "ActiveDirectory\Get-LocalAdminMembers.ps1",
            "ActiveDirectory\Get-StaleADAccounts.ps1",
            "ActiveDirectory\Test-ADKerberosDelegation.ps1",
            "ActiveDirectory\Test-ADRoastingExposure.ps1",
            "ActiveDirectory\Test-ADAdminSDHolderDrift.ps1",
            "ActiveDirectory\Test-ADLapsHygiene.ps1",
            "ActiveDirectory\Test-ADGroupPolicyHygiene.ps1",
            "ActiveDirectory\Test-ADIDNSZoneSecurity.ps1",
            "PKI\Test-ADCSCertificateTemplates.ps1",
            "PKI\Test-ADCSAuthorityPosture.ps1",
            "ADFS\Test-AdfsCertificateSecurity.ps1",
            "ADFS\Test-AdfsRelyingPartyTrustPosture.ps1",
            "ADFS\Test-AdfsExtranetLockoutPosture.ps1",
            "Security\Get-ExpiringCertificates.ps1",
            "Security\Set-WindowsTlsHardening.ps1",
            "Security\Test-GraphQLIntrospection.ps1",
            "Utility\Convert-YamlToPSCustomObject.ps1",
            "Utility\Compare-WindowsHotfixes.ps1"
        ) | ForEach-Object {
            @{
                RelPath  = $_
                FullPath = Join-Path $repoRoot $_
                LeafName = Split-Path $_ -Leaf
            }
        }
    }

    BeforeAll {
        $repoRoot = Split-Path -Parent $PSScriptRoot
    }

    Context "PowerShell Abstract Syntax Tree Validation" {
        It "Parses '<Name>' cleanly without AST syntax errors" -ForEach $discoveredScripts {
            $parseErrors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($FullName, [ref]$null, [ref]$parseErrors)
            @($parseErrors).Count | Should -Be 0
        }
    }

    Context "Script Architecture and Metadata Standards" {
        It "Verifies '<LeafName>' exists and contains [CmdletBinding()]" -ForEach $expectedScripts {
            Test-Path $FullPath | Should -Be $true
            $content = Get-Content $FullPath -Raw
            $content -match '\[CmdletBinding\(.*?\)\]' | Should -Be $true
        }

        It "Verifies '<LeafName>' contains complete comment-based help tags" -ForEach $expectedScripts {
            $content = Get-Content $FullPath -Raw
            ($content -match '\.SYNOPSIS') | Should -Be $true
            ($content -match '\.DESCRIPTION') | Should -Be $true
            ($content -match '\.EXAMPLE') | Should -Be $true
            ($content -match '\.NOTES') | Should -Be $true
        }
    }

    Context "Utility and Security Execution" {
        It "Converts structured YAML string to native PSCustomObject" {
            $convScript = Join-Path $repoRoot "Utility\Convert-YamlToPSCustomObject.ps1"
            $yaml = @"
service:
  name: test-app
  port: 8080
  active: true
"@
            $res = & $convScript -YamlContent $yaml
            $null -ne $res | Should -Be $true
            $res.service.name | Should -Be "test-app"
            $res.service.port | Should -Be 8080
            $res.service.active | Should -Be $true
        }

        It "Runs Set-WindowsTlsHardening in -AuditOnly mode" {
            $tlsScript = Join-Path $repoRoot "Security\Set-WindowsTlsHardening.ps1"
            $report = & $tlsScript -AuditOnly
            $null -ne $report | Should -Be $true
            @($report).Count | Should -BeGreaterOrEqual 20
        }

        It "Queries local machine hotfixes via Compare-WindowsHotfixes" {
            $hfScript = Join-Path $repoRoot "Utility\Compare-WindowsHotfixes.ps1"
            $summary = & $hfScript -ComputerName 'localhost'
            $null -ne $summary | Should -Be $true
            @($summary).Count | Should -BeGreaterOrEqual 1
        }
    }

    Context "AD and ADCS Auditor Regression Tests" {
        BeforeAll {
            # Pre-load Microsoft.PowerShell.Security before mocking Import-Module so Get-Acl remains resolvable
            Import-Module -Name Microsoft.PowerShell.Security -ErrorAction Stop

            # Ensure AD cmdlet stubs exist on hosts without RSAT so Pester Mock can bind
            $createdStubs = @()
            $stubDefs = @{
                'Get-ADRootDSE'     = { param($Server, $Credential) }
                'Get-ADObject'      = { param($Identity, $SearchBase, $LDAPFilter, $Filter, $Properties, $Server, $Credential) }
                'Get-ADGroup'       = { param($Identity, $Filter, $Properties, $Server, $Credential) }
                'Get-ADGroupMember' = { param($Identity, [switch]$Recursive, $Server, $Credential) }
            }
            foreach ($cmdName in $stubDefs.Keys) {
                if (-not (Get-Command -Name $cmdName -ErrorAction SilentlyContinue)) {
                    Set-Item -Path "Function:\global:$cmdName" -Value $stubDefs[$cmdName]
                    $createdStubs += $cmdName
                }
            }
        }

        AfterAll {
            foreach ($stub in $createdStubs) {
                Remove-Item -Path "Function:\global:$stub" -ErrorAction SilentlyContinue
            }
        }

        It "Detects ESC1, ESC4, Account Operators (S-1-5-32-548), and scalar CA/template counts with real ActiveDirectorySecurity" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "PKI\Test-ADCSCertificateTemplates.ps1"
            $configDn = 'CN=Configuration,DC=example,DC=com'
            $tmplDn = "CN=VulnTemplate1,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    configurationNamingContext = $configDn
                    dnsHostName                = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKIEnrollmentService)' } {
                [PSCustomObject]@{
                    dNSHostName          = 'ca01.example.com'
                    certificateTemplates = 'VulnTemplate1'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKICertificateTemplate)' } {
                [PSCustomObject]@{
                    name                          = 'VulnTemplate1'
                    displayName                   = 'Vuln Template 1'
                    distinguishedName             = $tmplDn
                    'msPKI-Certificate-Name-Flag' = 0x00000001
                    'msPKI-Enrollment-Flag'       = 0
                    'msPKI-RA-Signature'          = 0
                    pKIExtendedKeyUsage           = @('1.3.6.1.5.5.7.3.2')
                }
            }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $acctOpsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-548')
            $enrollRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $acctOpsSid,
                [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow,
                [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
            )
            $secDesc.AddAccessRule($enrollRule)

            $domainUsersSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-513')
            $writeDaclRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $domainUsersSid,
                [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $secDesc.AddAccessRule($writeDaclRule)

            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\*' } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com')
            $findings.Count | Should -Be 2
            @($findings | Where-Object { $_.ControlId -eq 'PKI-ESC-001' }).Count | Should -Be 1
            @($findings | Where-Object { $_.ControlId -eq 'PKI-ESC-004' }).Count | Should -Be 1
        }

        It "Flags ESC9 when CT_FLAG_NO_SECURITY_EXTENSION (0x00080000) is set on an authentication template" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "PKI\Test-ADCSCertificateTemplates.ps1"
            $configDn = 'CN=Configuration,DC=example,DC=com'
            $tmplDn = "CN=Esc9Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    configurationNamingContext = $configDn
                    dnsHostName                = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKIEnrollmentService)' } {
                [PSCustomObject]@{
                    dNSHostName          = 'ca01.example.com'
                    certificateTemplates = @('Esc9Template')
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKICertificateTemplate)' } {
                [PSCustomObject]@{
                    name                                   = 'Esc9Template'
                    displayName                            = 'ESC9 Template'
                    distinguishedName                      = $tmplDn
                    'msPKI-Certificate-Name-Flag'          = 0
                    'msPKI-Enrollment-Flag'                = 0x00080000
                    'msPKI-RA-Signature'                   = 0
                    pKIExtendedKeyUsage                    = $null
                    'msPKI-Certificate-Application-Policy' = @('1.3.6.1.5.5.7.3.2')
                }
            }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $authUsersSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
            $enrollRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $authUsersSid,
                [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow,
                [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
            )
            $secDesc.AddAccessRule($enrollRule)
            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\*' } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com')
            $findings.Count | Should -Be 1
            $findings[0].ControlId | Should -Be 'PKI-ESC-009'
            $findings[0].Category | Should -Be 'ADCS.Templates.ESC9'
        }

        It 'Evaluates msPKI-Certificate-Application-Policy and avoids the @($null) empty-EKU trap' {
            $scriptPath = Join-Path "$PSScriptRoot\.." "PKI\Test-ADCSCertificateTemplates.ps1"
            $configDn = 'CN=Configuration,DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    configurationNamingContext = $configDn
                    dnsHostName                = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKIEnrollmentService)' } {
                [PSCustomObject]@{
                    dNSHostName          = 'ca01.example.com'
                    certificateTemplates = @('ServerAuthViaAppPolicy', 'AgentViaAppPolicy', 'TrulyEmptyEku')
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKICertificateTemplate)' } {
                @(
                    [PSCustomObject]@{
                        name                                   = 'ServerAuthViaAppPolicy'
                        displayName                            = 'Server Auth via App Policy'
                        distinguishedName                      = "CN=ServerAuthViaAppPolicy,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
                        'msPKI-Certificate-Name-Flag'          = 0
                        'msPKI-Enrollment-Flag'                = 0
                        'msPKI-RA-Signature'                   = 0
                        pKIExtendedKeyUsage                    = $null
                        'msPKI-Certificate-Application-Policy' = @('1.3.6.1.5.5.7.3.1')
                    },
                    [PSCustomObject]@{
                        name                                   = 'AgentViaAppPolicy'
                        displayName                            = 'Agent via App Policy'
                        distinguishedName                      = "CN=AgentViaAppPolicy,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
                        'msPKI-Certificate-Name-Flag'          = 0
                        'msPKI-Enrollment-Flag'                = 0
                        'msPKI-RA-Signature'                   = 0
                        pKIExtendedKeyUsage                    = $null
                        'msPKI-Certificate-Application-Policy' = @('1.3.6.1.4.1.311.20.2.1')
                    },
                    [PSCustomObject]@{
                        name                                   = 'TrulyEmptyEku'
                        displayName                            = 'Truly Empty EKU'
                        distinguishedName                      = "CN=TrulyEmptyEku,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
                        'msPKI-Certificate-Name-Flag'          = 0
                        'msPKI-Enrollment-Flag'                = 0
                        'msPKI-RA-Signature'                   = 0
                        pKIExtendedKeyUsage                    = $null
                        'msPKI-Certificate-Application-Policy' = $null
                    }
                )
            }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $authUsersSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
            $enrollRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $authUsersSid,
                [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow,
                [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
            )
            $secDesc.AddAccessRule($enrollRule)
            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\*' } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com')
            @($findings | Where-Object { $_.TemplateName -eq 'ServerAuthViaAppPolicy' }).Count | Should -Be 0
            @($findings | Where-Object { $_.TemplateName -eq 'AgentViaAppPolicy' -and $_.ControlId -eq 'PKI-ESC-003' }).Count | Should -Be 1
            @($findings | Where-Object { $_.TemplateName -eq 'TrulyEmptyEku' -and $_.ControlId -eq 'PKI-ESC-002' }).Count | Should -Be 1
        }

        It "Supports backwards-compatible mock .SecurityIdentifier ACEs and unresolvable NTAccount ACEs safely under StrictMode" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "PKI\Test-ADCSCertificateTemplates.ps1"
            $configDn = 'CN=Configuration,DC=example,DC=com'
            $tmplDn = "CN=MockAceTemplate,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    configurationNamingContext = $configDn
                    dnsHostName                = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKIEnrollmentService)' } {
                [PSCustomObject]@{
                    dNSHostName          = 'ca01.example.com'
                    certificateTemplates = @('MockAceTemplate')
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKICertificateTemplate)' } {
                [PSCustomObject]@{
                    name                          = 'MockAceTemplate'
                    displayName                   = 'Mock ACE Template'
                    distinguishedName             = $tmplDn
                    'msPKI-Certificate-Name-Flag' = 0x00000001
                    'msPKI-Enrollment-Flag'       = 0
                    'msPKI-RA-Signature'          = 0
                    pKIExtendedKeyUsage           = @('1.3.6.1.5.5.7.3.2')
                }
            }

            $mockAcl = [PSCustomObject]@{
                Access = @(
                    [PSCustomObject]@{
                        AccessControlType     = [System.Security.AccessControl.AccessControlType]::Allow
                        IdentityReference     = [System.Security.Principal.NTAccount]'EXAMPLE\UnresolvableUser'
                        ActiveDirectoryRights = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
                        ObjectType            = [Guid]::Empty
                    },
                    [PSCustomObject]@{
                        AccessControlType     = [System.Security.AccessControl.AccessControlType]::Allow
                        SecurityIdentifier    = [PSCustomObject]@{ Value = 'S-1-5-21-1111111111-2222222222-3333333333-513' }
                        IdentityReference     = [PSCustomObject]@{ Value = 'EXAMPLE\Domain Users' }
                        ActiveDirectoryRights = [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight
                        ObjectType            = [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
                    }
                )
            }
            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\*' } { $mockAcl }

            $findings = @(& $scriptPath -Domain 'example.com')
            $findings.Count | Should -Be 1
            $findings[0].ControlId | Should -Be 'PKI-ESC-001'
            $findings[0].ObservedValue -match 'S-1-5-21-1111111111-2222222222-3333333333-513' | Should -Be $true
        }

        It "Detects anomalous AdminSDHolder ACEs on real ActiveDirectorySecurity objects without StrictMode failures" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "ActiveDirectory\Test-ADAdminSDHolderDrift.ps1"
            $domainDn = 'DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    defaultNamingContext = $domainDn
                    dnsHostName          = 'dc01.example.com'
                }
            }
            Mock Get-ADGroup { $null }
            Mock Get-ADObject { @() }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $daSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-512')
            $rogueSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-1005')
            $deniedSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-1006')

            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($adminsSid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll, [System.Security.AccessControl.AccessControlType]::Allow)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($daSid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll, [System.Security.AccessControl.AccessControlType]::Allow)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($rogueSid, [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl, [System.Security.AccessControl.AccessControlType]::Allow)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($deniedSid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll, [System.Security.AccessControl.AccessControlType]::Deny)))

            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\CN=AdminSDHolder,*' } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com')
            $findings.Count | Should -Be 1
            $findings[0].ControlId | Should -Be 'AD-SDPROP-001'
            $findings[0].Severity | Should -Be 'Critical'
            $findings[0].ObservedValue -match 'S-1-5-21-1111111111-2222222222-3333333333-1005' | Should -Be $true
        }

        It "Queries both users and computers during Test-ADKerberosDelegation domain-wide sweeps" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "ActiveDirectory\Test-ADKerberosDelegation.ps1"
            $domainDn = 'DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    defaultNamingContext = $domainDn
                    dnsHostName          = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -match '\(objectClass=user\)' } {
                [PSCustomObject]@{
                    sAMAccountName     = 'tier0-admin'
                    distinguishedName  = "CN=tier0-admin,OU=Admins,$domainDn"
                    userAccountControl = 512
                    primaryGroupID     = 513
                    adminCount         = 1
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -match '\(objectClass=computer\)' } {
                [PSCustomObject]@{
                    sAMAccountName     = 'APP01$'
                    distinguishedName  = "CN=APP01,OU=Servers,$domainDn"
                    userAccountControl = 0x00081000
                    primaryGroupID     = 515
                }
            }

            $findings = @(& $scriptPath -Domain 'example.com')
            Should -Invoke Get-ADObject -Times 1 -Exactly -ParameterFilter { $LDAPFilter -match '\(objectClass=user\)' }
            Should -Invoke Get-ADObject -Times 1 -Exactly -ParameterFilter { $LDAPFilter -match '\(objectClass=computer\)' }
            $findings.Count | Should -Be 2
            @($findings | Where-Object { $_.ControlId -eq 'AD-DELEG-001' -and $_.sAMAccountName -eq 'APP01$' }).Count | Should -Be 1
            @($findings | Where-Object { $_.ControlId -eq 'AD-DELEG-003' -and $_.sAMAccountName -eq 'tier0-admin' }).Count | Should -Be 1
        }

        It "Filters out explicit Deny ACEs in Test-DCSyncReplicationRights while reporting Allow replication ACEs" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "ActiveDirectory\Test-DCSyncReplicationRights.ps1"
            $domainDn = 'DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    defaultNamingContext = $domainDn
                    dnsHostName          = 'dc01.example.com'
                }
            }
            Mock Get-ADObject { [PSCustomObject]@{ DistinguishedName = $domainDn } }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $getChangesAllGuid = [Guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'

            $denyReplSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-2001')
            $denyGenericSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-2002')
            $allowReplSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-2003')
            $edcSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-9')

            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($denyReplSid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Deny, $getChangesAllGuid)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($denyGenericSid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll, [System.Security.AccessControl.AccessControlType]::Deny)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($allowReplSid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Allow, $getChangesAllGuid)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($edcSid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Allow, $getChangesAllGuid)))

            Mock Get-Acl -ParameterFilter { $Path -eq "AD:\$domainDn" } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com' -Partition 'Domain')
            $findings.Count | Should -Be 1
            $findings[0].SID | Should -Be 'S-1-5-21-1111111111-2222222222-3333333333-2003'
            $findings[0].AccessControlType | Should -Be 'Allow'
            $findings[0].RiskLevel | Should -Be 'Critical'
        }

        It "Does not falsely flag ESC1 on CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME (0x00010000) alone while flagging 0x00000001" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "PKI\Test-ADCSCertificateTemplates.ps1"
            $configDn = 'CN=Configuration,DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    configurationNamingContext = $configDn
                    dnsHostName                = 'dc01.example.com'
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKIEnrollmentService)' } {
                [PSCustomObject]@{
                    dNSHostName          = 'ca01.example.com'
                    certificateTemplates = @('SanIgnoredFlagTemplate', 'SubjectFlagTemplate')
                }
            }
            Mock Get-ADObject -ParameterFilter { $LDAPFilter -eq '(objectClass=pKICertificateTemplate)' } {
                @(
                    [PSCustomObject]@{
                        name                          = 'SanIgnoredFlagTemplate'
                        displayName                   = 'SAN Ignored Flag Template'
                        distinguishedName             = "CN=SanIgnoredFlagTemplate,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
                        'msPKI-Certificate-Name-Flag' = 0x00010000
                        'msPKI-Enrollment-Flag'       = 0
                        'msPKI-RA-Signature'          = 0
                        pKIExtendedKeyUsage           = @('1.3.6.1.5.5.7.3.2')
                    },
                    [PSCustomObject]@{
                        name                          = 'SubjectFlagTemplate'
                        displayName                   = 'Subject Flag Template'
                        distinguishedName             = "CN=SubjectFlagTemplate,CN=Certificate Templates,CN=Public Key Services,CN=Services,$configDn"
                        'msPKI-Certificate-Name-Flag' = 0x00000001
                        'msPKI-Enrollment-Flag'       = 0
                        'msPKI-RA-Signature'          = 0
                        pKIExtendedKeyUsage           = @('1.3.6.1.5.5.7.3.2')
                    }
                )
            }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $authUsersSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
            $autoEnrollRule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $authUsersSid,
                [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
                [System.Security.AccessControl.AccessControlType]::Allow,
                [Guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
            )
            $secDesc.AddAccessRule($autoEnrollRule)
            Mock Get-Acl -ParameterFilter { $Path -like 'AD:\*' } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com')
            @($findings | Where-Object { $_.TemplateName -eq 'SanIgnoredFlagTemplate' -and $_.ControlId -eq 'PKI-ESC-001' }).Count | Should -Be 0
            @($findings | Where-Object { $_.TemplateName -eq 'SubjectFlagTemplate' -and $_.ControlId -eq 'PKI-ESC-001' }).Count | Should -Be 1
        }

        It "Classifies DCSync replication GUIDs 1131f6aa (Get-Changes -> High) and 89e95b76 (Filtered-Set -> Medium) accurately" {
            $scriptPath = Join-Path "$PSScriptRoot\.." "ActiveDirectory\Test-DCSyncReplicationRights.ps1"
            $domainDn = 'DC=example,DC=com'

            Mock Import-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } {}
            Mock Get-ADRootDSE {
                [PSCustomObject]@{
                    defaultNamingContext = $domainDn
                    dnsHostName          = 'dc01.example.com'
                }
            }
            Mock Get-ADObject { [PSCustomObject]@{ DistinguishedName = $domainDn } }

            $secDesc = New-Object System.DirectoryServices.ActiveDirectorySecurity
            $getChangesGuid = [Guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            $filteredSetGuid = [Guid]'89e95b76-444d-4c62-991a-0facbeda640c'

            $getChangesSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-2010')
            $filteredSetSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-1111111111-2222222222-3333333333-2011')

            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($getChangesSid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Allow, $getChangesGuid)))
            $secDesc.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($filteredSetSid, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Allow, $filteredSetGuid)))

            Mock Get-Acl -ParameterFilter { $Path -eq "AD:\$domainDn" } { $secDesc }

            $findings = @(& $scriptPath -Domain 'example.com' -Partition 'Domain')
            $findings.Count | Should -Be 2

            $getChangesFinding = $findings | Where-Object { $_.ObjectTypeGUID -eq '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' }
            $filteredSetFinding = $findings | Where-Object { $_.ObjectTypeGUID -eq '89e95b76-444d-4c62-991a-0facbeda640c' }

            $null -ne $getChangesFinding | Should -Be $true
            $getChangesFinding.RightName | Should -Be 'DS-Replication-Get-Changes'
            $getChangesFinding.RiskLevel | Should -Be 'High'

            $null -ne $filteredSetFinding | Should -Be $true
            $filteredSetFinding.RightName | Should -Be 'DS-Replication-Get-Changes-In-Filtered-Set'
            $filteredSetFinding.RiskLevel | Should -Be 'Medium'
        }
    }
}
