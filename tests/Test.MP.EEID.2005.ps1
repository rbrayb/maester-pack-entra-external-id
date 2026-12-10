function Test-MtExternalIdentityCustomProviderLink {
    <#
        .SYNOPSIS
            Reviews custom OIDC identity providers not linked to an Entra External ID user flow.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.2005',
        Title              = 'Review custom OIDC identity providers not linked to a user flow',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'authentication',
        ResourceType       = 'Connector',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:IdentityProvider.Read.All'),
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = ('rbrayb'),
        Tag                = ('UserFlows')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $allProviders = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/identityProviders' -ErrorAction Stop)
    foreach ($provider in $allProviders) {
        if (-not $provider.'@odata.type') { throw 'An identity provider was returned without @odata.type; custom providers cannot be identified.' }
    }
    $customProviders = @($allProviders | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.oidcIdentityProvider' })
    foreach ($provider in $customProviders) {
        if (-not $provider.id) { throw 'A custom OIDC identity provider was returned without an id; user flow links cannot be evaluated.' }
    }
    if ($customProviders.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $userFlows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)
    $linkedProviderIds = foreach ($flow in $userFlows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; identity provider links cannot be evaluated.' }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $uri = "identity/authenticationEventsFlows/$flowId/microsoft.graph.externalUsersSelfServiceSignUpEventsFlow/onAuthenticationMethodLoadStart/microsoft.graph.onAuthenticationMethodLoadStartExternalUsersSelfServiceSignUp/identityProviders"
        $providers = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri $uri -ErrorAction Stop)
        foreach ($provider in $providers) {
            if (-not $provider.id) { throw 'A user flow identity provider was returned without an id; links cannot be evaluated.' }
            $provider.id
        }
    }

    $unlinkedProviders = @($customProviders | Where-Object { $_.id -notin $linkedProviderIds })

    if ($unlinkedProviders.Count -eq 0) {
        $testResultMarkdown = "All $($customProviders.Count) custom OIDC identity provider(s) are linked to at least one user flow."
    } else {
        $rows = $unlinkedProviders | ForEach-Object { "| $(Get-MtSafeMarkdown $_.displayName) | $(Get-MtSafeMarkdown $_.id) |" }
        $testResultMarkdown = "**Custom OIDC identity providers not linked to a user flow ($($unlinkedProviders.Count) of $($customProviders.Count)):**`n`n" +
            "An unlinked provider may still be used for invitation redemption via domain_hint. Review its intended use before making changes.`n`n" +
            "| Display name | Id |`n| --- | --- |`n" + ($rows -join "`n")
    }

    Add-MtTestResultDetail -Result $testResultMarkdown -Investigate:($unlinkedProviders.Count -gt 0)

    return $true
}
