function Test-MtExternalIdentityApplicationUserReadGrant {
    <#
        .SYNOPSIS
            Checks that every application linked to an Entra External ID user flow has the
            Microsoft Graph User.Read delegated permission granted with admin consent.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1005',
        Title              = 'Should have User.Read granted with admin consent for linked applications',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:Application.Read.All', 'Graph:Scope:Directory.Read.All'),
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = ('rbrayb'),
        Tag                = ('UserFlows')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $userFlows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)

    $graphLookupDone = $false
    $hasLinkedApps = $false
    $linkedAppResults = @()
    foreach ($flow in $userFlows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; linked applications cannot be evaluated.' }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $linkedApps = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri "identity/authenticationEventsFlows/$flowId/conditions/applications/includeApplications" -ErrorAction Stop)
        if ($flow.conditions.applications.includeAllApplications -eq $true) {
            $linkedApps += @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' -Select 'appId' -ErrorAction Stop)
        }
        $linkedAppIds = @{}
        foreach ($linkedApp in $linkedApps) {
            if (-not $linkedApp.appId) { throw 'A linked application was returned without an appId; its consent cannot be evaluated.' }
            $linkedAppIds[[string]$linkedApp.appId] = $true
        }
        foreach ($appId in $linkedAppIds.Keys) {
            $hasLinkedApps = $true
            $escapedAppId = $appId.Replace("'", "''")

            if (-not $graphLookupDone) {
                # Microsoft Graph's own well-known appId; resolve its service principal once.
                $graphSp = Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'servicePrincipals' -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -ErrorAction Stop | Select-Object -First 1
                $graphLookupDone = $true
            }

            $sp = $null
            $app = $null
            $grants = @()
            try {
                $sp = Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'servicePrincipals' -Filter "appId eq '$escapedAppId'" -ErrorAction Stop | Select-Object -First 1
                if ($sp) {
                    if (-not $graphSp -or -not $graphSp.id) {
                        throw 'Cannot evaluate delegated grants because the Microsoft Graph service principal was not found.'
                    }
                    $grants = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri "servicePrincipals/$($sp.id)/oauth2PermissionGrants" -ErrorAction Stop |
                        Where-Object { $_.resourceId -eq $graphSp.id })
                }
            } catch {
                if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
                    Add-MtTestResultDetail -SkippedBecause NotAuthorized
                } else {
                    Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
                }
                return $null
            }

            # Service principal display names are occasionally blank; fall back to the app registration object.
            if (-not $sp -or -not $sp.displayName) {
                try {
                    $app = Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' -Filter "appId eq '$escapedAppId'" -ErrorAction Stop | Select-Object -First 1
                } catch {
                    Write-Verbose "Failed to resolve application registration for appId '$appId' - $($_.Exception.Message)"
                }
            }

            $appDisplayName = if ($sp -and $sp.displayName) { $sp.displayName } elseif ($app -and $app.displayName) { $app.displayName } else { $null }
            $appName = if ($appDisplayName) { $appDisplayName } else { "$appId (name unavailable)" }

            $adminConsentedUserReadGrant = $grants | Where-Object {
                $_.consentType -eq 'AllPrincipals' -and ($_.scope -split '\s+') -contains 'User.Read'
            }

            $linkedAppResults += [pscustomobject]@{
                FlowDisplayName = $flow.displayName
                AppName         = $appName
                AppId           = $appId
                SpFound         = [bool]$sp
                Grants          = $grants
                HasGrant        = [bool]$adminConsentedUserReadGrant
            }
        }
    }

    if (-not $hasLinkedApps) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $failingResults = @($linkedAppResults | Where-Object { -not $_.SpFound -or -not $_.HasGrant })

    if ($failingResults.Count -gt 0) {
        $rows = $failingResults | ForEach-Object {
            if (-not $_.SpFound) {
                $grantsSummary = '*(service principal not found)*'
            } else {
                $scopesSummary = ($_.Grants | ForEach-Object { "$(Get-MtSafeMarkdown $_.scope) (consentType: $(Get-MtSafeMarkdown $_.consentType))" }) -join '; '
                $grantsSummary = if ($scopesSummary) { $scopesSummary } else { '*(none)*' }
            }
            "| $(Get-MtSafeMarkdown $_.FlowDisplayName) | $(Get-MtSafeMarkdown $_.AppName) | $(Get-MtSafeMarkdown $_.AppId) | $grantsSummary |"
        }
        $testResultMarkdown = "**Linked applications missing User.Read with admin consent ($($failingResults.Count) of $($linkedAppResults.Count)):**`n`n" +
            "| User flow | Application | Application (appId) | Delegated Graph grants |`n| --- | --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $testResultMarkdown = "All $($linkedAppResults.Count) linked application(s) have Microsoft Graph User.Read granted with admin consent."
    }

    Add-MtTestResultDetail -Result $testResultMarkdown

    return $failingResults.Count -eq 0
}
