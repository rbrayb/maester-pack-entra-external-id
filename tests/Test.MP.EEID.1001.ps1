function Test-EeidApplicationSignInAudience {
    <#
        .SYNOPSIS
            Checks that application registrations in an Entra External ID tenant use the single-tenant sign-in audience.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.1001',
        Title              = 'Application registrations should use the single-tenant sign-in audience',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'applications',
        ResourceType       = 'Application',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Service            = 'Graph',
        Permission         = 'Graph:Scope:Application.Read.All',
        TenantType         = 'External',
        Lifecycle          = 'Preview',
        Author             = 'rbrayb'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $applications = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'applications' `
            -Select 'id,appId,displayName,signInAudience' -ErrorAction Stop)

    if ($applications.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $nonSingleTenantApps = @($applications | Where-Object { $_.signInAudience -ne 'AzureADMyOrg' })
    if ($nonSingleTenantApps.Count -gt 0) {
        $rows = $nonSingleTenantApps | ForEach-Object {
            $audience = if ($_.signInAudience) { $_.signInAudience } else { '(not returned)' }
            "| $(Get-MtSafeMarkdown $_.displayName) | $(Get-MtSafeMarkdown $_.appId) | $(Get-MtSafeMarkdown $_.id) | $(Get-MtSafeMarkdown $audience) |"
        }
        $testResultMarkdown = "**Application registrations without the single-tenant audience ($($nonSingleTenantApps.Count) of $($applications.Count)):**`n`n" +
            "| Application | Application (appId) | Object id | Sign-in audience |`n| --- | --- | --- | --- |`n" + ($rows -join "`n")
    } else {
        $testResultMarkdown = "All $($applications.Count) application registration(s) use the AzureADMyOrg sign-in audience."
    }

    Add-MtTestResultDetail -Result $testResultMarkdown -Investigate:($nonSingleTenantApps.Count -gt 0)
    return $true
}
