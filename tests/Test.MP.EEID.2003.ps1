function Test-MtExternalIdentityUserFlowApplicationLink {
    <#
        .SYNOPSIS
            Checks that every Entra External ID user flow is linked to at least one application.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.2003',
        Title              = 'Each user flow must be linked to at least one application',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'authentication',
        ResourceType       = 'UserFlow',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = 'Graph:Scope:EventListener.Read.All',
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = ('rbrayb'),
        Tag                = ('UserFlows')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $userFlows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)
    if ($userFlows.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $unlinkedFlows = @(foreach ($flow in $userFlows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; linked applications cannot be evaluated.' }
        if ($flow.conditions.applications.includeAllApplications -eq $true) { continue }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $links = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri "identity/authenticationEventsFlows/$flowId/conditions/applications/includeApplications" -ErrorAction Stop)
        foreach ($link in $links) {
            if (-not $link.appId) { throw 'A linked application was returned without an appId; the user flow cannot be evaluated.' }
        }
        if ($links.Count -eq 0) { $flow }
    })

    if ($unlinkedFlows.Count -gt 0) {
        $rows = $unlinkedFlows | ForEach-Object { "| $(Get-MtSafeMarkdown $_.displayName) | $(Get-MtSafeMarkdown $_.id) |" }
        $testResultMarkdown = "**Unlinked user flows ($($unlinkedFlows.Count) of $($userFlows.Count)):**`n`n" +
            "| Display name | Id |`n| --- | --- |`n" + ($rows -join "`n")
    } else {
        $testResultMarkdown = "All $($userFlows.Count) user flow(s) are linked to at least one application."
    }

    Add-MtTestResultDetail -Result $testResultMarkdown

    return $unlinkedFlows.Count -eq 0
}
