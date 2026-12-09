function Test-MtExternalIdentityUserFlowSignUp {
    <#
    .SYNOPSIS
    Reviews the sign-up setting of External ID user flows.
    #>
    [MaesterTest(
        Id           = 'MP.EEID.2001',
        Title        = 'Review user flow sign-up settings',
        Product      = 'entra',
        Feature      = 'external-identities',
        Area         = 'infrastructure',
        ResourceType = 'UserFlow',
        Severity     = 'Info',
        Mitre        = 'None',
        Service      = 'Graph',
        Permission   = 'Graph:Scope:EventListener.Read.All',
        TenantType   = 'External',
        Lifecycle    = 'Preview',
        Author       = 'rbrayb'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $flows = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri 'identity/authenticationEventsFlows' -ErrorAction Stop)
    if ($flows.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $on = [System.Collections.Generic.List[object]]::new()
    $off = [System.Collections.Generic.List[object]]::new()
    $unknown = [System.Collections.Generic.List[object]]::new()
    foreach ($flow in $flows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; its sign-up setting cannot be evaluated.' }
        $setting = $flow.onInteractiveAuthFlowStart.isSignUpAllowed
        if ($setting -isnot [bool]) {
            $unknown.Add($flow)
        } elseif ($setting) {
            $on.Add($flow)
        } else {
            $off.Add($flow)
        }
    }

    $result = "The tables show the sign-up setting on External ID user flows, not a guarantee of effective sign-up access.`n`n"
    foreach ($group in @(@{ Title = 'Sign-up on'; Rows = $on }, @{ Title = 'Sign-up off'; Rows = $off }, @{ Title = 'Sign-up setting unknown'; Rows = $unknown })) {
        if ($group.Title -eq 'Sign-up setting unknown' -and $group.Rows.Count -eq 0) { continue }
        $result += "**$($group.Title) ($($group.Rows.Count)):**`n`n| User flow | User flow ID |`n| --- | --- |`n"
        if ($group.Rows.Count -eq 0) { $result += "| None | - |`n" }
        foreach ($flow in $group.Rows) {
            $result += "| $(Get-MtSafeMarkdown $flow.displayName) | $(Get-MtSafeMarkdown $flow.id) |`n"
        }
        $result += "`n"
    }
    Add-MtTestResultDetail -Result $result -Investigate
    return $true
}
