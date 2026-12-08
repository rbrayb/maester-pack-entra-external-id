function Test-EeidUserFlowApplicationSignInActivity {
    <#
    .SYNOPSIS
    Reviews sign-in activity for applications linked to External ID user flows.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1004',
        Title              = 'Review linked applications with no observed sign-ins',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:Application.Read.All', 'Graph:Scope:AuditLog.Read.All'),
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        LongRunning,
        Author             = 'rbrayb',
        Tag                = 'UserFlows'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Number of days to look back for reported client activity.
        [Parameter()]
        [ValidateRange(1, 365)]
        [int] $MaximumInactiveDays = 7
    )

    $flows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)
    $linkedAppIds = @{}
    $includeAll = $false
    foreach ($flow in $flows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; linked applications cannot be evaluated.' }
        if ($flow.conditions.applications.includeAllApplications -eq $true) { $includeAll = $true }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $links = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri "identity/authenticationEventsFlows/$flowId/conditions/applications/includeApplications" -ErrorAction Stop)
        foreach ($link in $links) {
            if (-not $link.appId) { throw 'A linked application was returned without an appId; its sign-in activity cannot be evaluated.' }
            $linkedAppIds[[string]$link.appId] = $true
        }
    }

    if (-not $includeAll -and $linkedAppIds.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $applications = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' `
            -Select 'id,appId,displayName' -ErrorAction Stop)
    $linkedApplications = @($applications | Where-Object { $includeAll -or $linkedAppIds.ContainsKey([string]$_.appId) })
    $foundIds = @{}
    $findings = [System.Collections.Generic.List[psobject]]::new()
    $now = [datetime]::UtcNow
    $start = $now.AddDays(-$MaximumInactiveDays).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $end = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    foreach ($app in $linkedApplications) {
        if (-not $app.appId) { throw 'An application was returned without an appId; linked applications cannot be evaluated.' }
        $foundIds[[string]$app.appId] = $true
    }

    $activityByApp = @{}
    if ($linkedApplications.Count -gt 0) {
        $activities = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'reports/servicePrincipalSignInActivities' -ErrorAction Stop)
        foreach ($activity in $activities) {
            if (-not $activity.appId) { throw 'A sign-in activity record was returned without an appId.' }
            $key = [string]$activity.appId
            if (-not $activityByApp.ContainsKey($key)) { $activityByApp[$key] = [System.Collections.Generic.List[object]]::new() }
            $activityByApp[$key].Add($activity)
        }
    }
    $cutoff = $now.AddDays(-$MaximumInactiveDays)
    foreach ($app in $linkedApplications) {
        $activityRecords = $activityByApp[[string]$app.appId]
        $latest = $null
        foreach ($record in $activityRecords) {
            foreach ($field in @('delegatedClientSignInActivity', 'applicationAuthenticationClientSignInActivity')) {
                $value = $record.$field.lastSignInDateTime
                if ($null -eq $value) { continue }
                $date = $value -as [datetimeoffset]
                if ($null -eq $date) { throw "Invalid client sign-in activity timestamp for application '$($app.appId)'." }
                if ($null -eq $latest -or $date.UtcDateTime -gt $latest) { $latest = $date.UtcDateTime }
            }
        }
        if ($null -eq $latest) {
            $findings.Add([pscustomobject]@{ Name = $app.displayName; AppId = $app.appId; Issue = 'No client activity timestamp returned' })
        } elseif ($latest -lt $cutoff) {
            $lastSeen = $latest.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            $findings.Add([pscustomobject]@{ Name = $app.displayName; AppId = $app.appId; Issue = "Last reported client activity: $lastSeen" })
        }
    }
    foreach ($appId in $linkedAppIds.Keys) {
        if (-not $foundIds.ContainsKey($appId)) {
            $findings.Add([pscustomobject]@{ Name = '(registration not found)'; AppId = $appId; Issue = 'Application registration not found' })
        }
    }
    if ($linkedApplications.Count -eq 0 -and $findings.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $scope = "Lookback: $MaximumInactiveDays day(s), $start to $end. The preview activity report can include incomplete sign-ins and may not cover all activity; absence of a timestamp does not establish that an application is unused."
    if ($findings.Count -gt 0) {
        $rows = $findings | ForEach-Object {
            "| $(Get-MtSafeMarkdown $_.Name) | $(Get-MtSafeMarkdown $_.AppId) | $(Get-MtSafeMarkdown $_.Issue) |"
        }
        $result = "**Linked applications requiring sign-in activity review ($($findings.Count) finding(s)):**`n`n$scope`n`n" +
            "| Application | Application (appId) | Finding |`n| --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $result = "Recent client activity was reported for each of $($linkedApplications.Count) linked application registration(s). $scope"
    }
    Add-MtTestResultDetail -Result $result -Investigate:($findings.Count -gt 0)
    return $true
}
