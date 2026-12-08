function Test-EeidUserFlowApplicationRedirectUris {
    <#
    .SYNOPSIS
    Reviews redirect URIs of application registrations linked to External ID user flows.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1002',
        Title              = 'Review unsafe redirect URIs on applications linked to user flows',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:Application.Read.All'),
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = 'rbrayb',
        Tag                = 'UserFlows'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $flows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)
    $linkedAppIds = @{}
    $includeAll = $false
    foreach ($flow in $flows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; linked applications cannot be evaluated.' }
        if ($flow.conditions.applications.includeAllApplications -eq $true) { $includeAll = $true }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $links = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri "identity/authenticationEventsFlows/$flowId/conditions/applications/includeApplications" -ErrorAction Stop)
        foreach ($link in $links) {
            if (-not $link.appId) { throw 'A linked application was returned without an appId; its redirect URIs cannot be evaluated.' }
            $linkedAppIds[[string]$link.appId] = $true
        }
    }

    if (-not $includeAll -and $linkedAppIds.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $applications = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' `
            -Select 'id,appId,displayName,web,spa,publicClient' -ErrorAction Stop)
    $linkedApplications = @($applications | Where-Object { $includeAll -or $linkedAppIds.ContainsKey([string]$_.appId) })
    $foundIds = @{}
    $findings = [System.Collections.Generic.List[psobject]]::new()
    foreach ($app in $linkedApplications) {
        if (-not $app.appId) { throw 'An application was returned without an appId; linked applications cannot be evaluated.' }
        $foundIds[[string]$app.appId] = $true
        foreach ($platform in @('web', 'spa', 'publicClient')) {
            foreach ($value in @($app.$platform.redirectUris)) {
                if ($null -eq $value) { continue }
                $redirectUri = [string]$value
                $parsed = $null
                $issue = if ($redirectUri.Contains('*')) {
                    'Wildcard'
                } elseif (-not [uri]::TryCreate($redirectUri, [System.UriKind]::Absolute, [ref]$parsed)) {
                    'Invalid absolute URI'
                } elseif ($parsed.Scheme -eq 'http' -and -not $parsed.IsLoopback) {
                    'HTTP without loopback'
                } elseif ($platform -ne 'publicClient' -and $parsed.Scheme -notin @('http', 'https')) {
                    'Non-HTTP(S) web or SPA URI'
                }
                if ($issue) {
                    $findings.Add([pscustomobject]@{ Name = $app.displayName; AppId = $app.appId; Platform = $platform; Uri = $redirectUri; Issue = $issue })
                }
            }
        }
    }
    foreach ($appId in $linkedAppIds.Keys) {
        if (-not $foundIds.ContainsKey($appId)) {
            $findings.Add([pscustomobject]@{ Name = '(registration not found)'; AppId = $appId; Platform = ''; Uri = ''; Issue = 'Application registration not found' })
        }
    }
    if ($includeAll -and $linkedApplications.Count -eq 0 -and $findings.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    if ($findings.Count -gt 0) {
        $rows = $findings | ForEach-Object {
            "| $(Get-MtSafeMarkdown $_.Name) | $(Get-MtSafeMarkdown $_.AppId) | $(Get-MtSafeMarkdown $_.Platform) | $(Get-MtSafeMarkdown $_.Uri) | $(Get-MtSafeMarkdown $_.Issue) |"
        }
        $result = "**Linked applications requiring redirect URI review ($($findings.Count) finding(s)):**`n`n" +
            "| Application | Application (appId) | Platform | Redirect URI | Issue |`n| --- | --- | --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $result = "No wildcard or non-loopback HTTP redirect URIs were found in $($linkedApplications.Count) linked application registration(s)."
    }
    Add-MtTestResultDetail -Result $result -Investigate:($findings.Count -gt 0)
    return $true
}
