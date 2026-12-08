function Test-EeidUserFlowApplicationClientSecrets {
    <#
    .SYNOPSIS
    Reviews client secrets on application registrations linked to External ID user flows.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1003',
        Title              = 'Review client secrets on applications linked to user flows',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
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
            if (-not $link.appId) { throw 'A linked application was returned without an appId; its credentials cannot be evaluated.' }
            $linkedAppIds[[string]$link.appId] = $true
        }
    }

    if (-not $includeAll -and $linkedAppIds.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $applications = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' `
            -Select 'id,appId,displayName,passwordCredentials' -ErrorAction Stop)
    $linkedApplications = @($applications | Where-Object { $includeAll -or $linkedAppIds.ContainsKey([string]$_.appId) })
    $foundIds = @{}
    $findings = [System.Collections.Generic.List[psobject]]::new()
    foreach ($app in $linkedApplications) {
        if (-not $app.appId) { throw 'An application was returned without an appId; linked applications cannot be evaluated.' }
        $foundIds[[string]$app.appId] = $true
        $credentialProperty = $app.PSObject.Properties['passwordCredentials']
        if ($null -eq $credentialProperty -or $null -eq $credentialProperty.Value) {
            $findings.Add([pscustomobject]@{ Name = $app.displayName; AppId = $app.appId; Issue = 'Client secret information not returned' })
        } else {
            $secrets = @($credentialProperty.Value | Where-Object { $null -ne $_ })
            if ($secrets.Count -gt 0) {
                $findings.Add([pscustomobject]@{ Name = $app.displayName; AppId = $app.appId; Issue = "$($secrets.Count) client secret(s) configured" })
            }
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

    if ($findings.Count -gt 0) {
        $rows = $findings | ForEach-Object {
            "| $(Get-MtSafeMarkdown $_.Name) | $(Get-MtSafeMarkdown $_.AppId) | $(Get-MtSafeMarkdown $_.Issue) |"
        }
        $result = "**Linked applications requiring client secret review ($($findings.Count) application(s)):**`n`n" +
            "Certificates can provide more secure client authentication than shared secrets. Review the application's requirements before changing credentials.`n`n" +
            "| Application | Application (appId) | Finding |`n| --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $result = "No client secrets were found in $($linkedApplications.Count) linked application registration(s)."
    }
    Add-MtTestResultDetail -Result $result -Investigate:($findings.Count -gt 0)
    return $true
}
