function Test-MtExternalIdentityApplicationCredentialExpiry {
    <#
        .SYNOPSIS
            Checks that applications linked to an Entra External ID user flow do not have
            expired or soon-to-expire client secrets/certificates.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1006',
        Title              = 'Should not have expired or expiring credentials for linked applications',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:Application.Read.All'),
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = ('rbrayb'),
        Tag                = ('UserFlows')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # How many days ahead of expiry a still-valid credential is flagged as "expiring soon".
        [ValidateRange(1, 365)]
        [int] $ExpiringWithinDays = 30
    )

    $userFlows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)

    $now = (Get-Date).ToUniversalTime()
    $warningCutoff = $now.AddDays($ExpiringWithinDays)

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
            if (-not $linkedApp.appId) { throw 'A linked application was returned without an appId; its credentials cannot be evaluated.' }
            $linkedAppIds[[string]$linkedApp.appId] = $true
        }
        foreach ($appId in $linkedAppIds.Keys) {
            $hasLinkedApps = $true
            $escapedAppId = $appId.Replace("'", "''")

            $app = $null
            try {
                $app = Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' -Filter "appId eq '$escapedAppId'" -ErrorAction Stop | Select-Object -First 1
            } catch {
                if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
                    Add-MtTestResultDetail -SkippedBecause NotAuthorized
                } else {
                    Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
                }
                return $null
            }

            $appName = if ($app -and $app.displayName) { $app.displayName } else { "$appId (name unavailable)" }

            $credentials = @()
            $credentials += @($app.passwordCredentials) | Where-Object { $_ -and $_.endDateTime } | ForEach-Object {
                [pscustomobject]@{ Type = 'Secret'; DisplayName = $_.displayName; EndDateTime = ([datetime]$_.endDateTime).ToUniversalTime() }
            }
            $credentials += @($app.keyCredentials) | Where-Object { $_ -and $_.endDateTime } | ForEach-Object {
                [pscustomobject]@{ Type = 'Certificate'; DisplayName = $_.displayName; EndDateTime = ([datetime]$_.endDateTime).ToUniversalTime() }
            }

            $expired = @($credentials | Where-Object { $_.EndDateTime -lt $now })
            $expiringSoon = @($credentials | Where-Object { $_.EndDateTime -ge $now -and $_.EndDateTime -le $warningCutoff })

            $linkedAppResults += [pscustomobject]@{
                FlowDisplayName = $flow.displayName
                AppName         = $appName
                AppId           = $appId
                AppFound        = [bool]$app
                Credentials     = $credentials
                Expired         = $expired
                ExpiringSoon    = $expiringSoon
            }
        }
    }

    if (-not $hasLinkedApps) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $failingResults = @($linkedAppResults | Where-Object { -not $_.AppFound -or $_.Expired.Count -gt 0 -or $_.ExpiringSoon.Count -gt 0 })

    if ($failingResults.Count -gt 0) {
        $rows = $failingResults | ForEach-Object {
            if (-not $_.AppFound) {
                $credentialsSummary = '*(application registration not found)*'
            } elseif ($_.Credentials.Count -eq 0) {
                $credentialsSummary = '*(no secrets or certificates configured)*'
            } else {
                $displayedCertificates = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $credentialsSummary = ($_.Credentials | Sort-Object EndDateTime | ForEach-Object {
                        $status = if ($_.EndDateTime -lt $now) { 'Expired' } elseif ($_.EndDateTime -le $warningCutoff) { 'Expiring soon' } else { 'OK' }
                        $summary = "$($_.Type) '$(Get-MtSafeMarkdown $_.DisplayName)' expires $($_.EndDateTime.ToString('yyyy-MM-dd')) ($status)"
                        if ($_.Type -ne 'Certificate' -or $displayedCertificates.Add($summary)) { $summary }
                    }) -join '; '
            }
            "| $(Get-MtSafeMarkdown $_.FlowDisplayName) | $(Get-MtSafeMarkdown $_.AppName) | $(Get-MtSafeMarkdown $_.AppId) | $credentialsSummary |"
        }
        $testResultMarkdown = "**Linked applications with expired/expiring credentials ($($failingResults.Count) of $($linkedAppResults.Count)):**`n`n" +
            "| User flow | Application | Application (appId) | Credentials |`n| --- | --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $testResultMarkdown = "No expired or expiring credentials were found for the $($linkedAppResults.Count) linked application(s)."
    }

    Add-MtTestResultDetail -Result $testResultMarkdown

    return $failingResults.Count -eq 0
}
