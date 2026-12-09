function Test-MtExternalIdentityUserFlowPasswordProvider {
    <#
    .SYNOPSIS
    Reviews password-enabled External ID user flows and tenant recovery method policies.
    #>
    [MaesterTest(
        Id           = 'MP.EEID.2002',
        Title        = 'Review user flows and password recovery methods',
        Product      = 'entra',
        Feature      = 'external-identities',
        Area         = 'infrastructure',
        ResourceType = 'UserFlow',
        Severity     = 'Info',
        Mitre        = 'None',
        Service      = 'Graph',
        Permission   = ('Graph:Scope:EventListener.Read.All', 'Graph:Scope:Policy.Read.AuthenticationMethod'),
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

    $passwordFlows = [System.Collections.Generic.List[object]]::new()
    $unknownFlows = [System.Collections.Generic.List[object]]::new()
    foreach ($flow in $flows) {
        if (-not $flow.id) { throw 'A user flow was returned without an id; its identity providers cannot be evaluated.' }
        $flowId = [uri]::EscapeDataString([string]$flow.id)
        $uri = "identity/authenticationEventsFlows/$flowId/microsoft.graph.externalUsersSelfServiceSignUpEventsFlow/onAuthenticationMethodLoadStart/microsoft.graph.onAuthenticationMethodLoadStartExternalUsersSelfServiceSignUp/identityProviders"
        $providers = @(Invoke-MtGraphRequest -ApiVersion beta -RelativeUri $uri -ErrorAction Stop)
        if (@($providers | Where-Object { $_.identityProviderType -eq 'EmailPassword' }).Count -gt 0) {
            $passwordFlows.Add($flow)
        } elseif ($providers.Count -eq 0 -or @($providers | Where-Object { -not $_.identityProviderType }).Count -gt 0) {
            $unknownFlows.Add($flow)
        }
    }

    $result = "Email with password is a prerequisite for customer password reset. The recovery method policies below are tenant-wide; they do not establish user eligibility, registered methods, or sign-in page configuration.`n`n"
    $result += "**User flows with email and password ($($passwordFlows.Count)):**`n`n| User flow | User flow ID |`n| --- | --- |`n"
    if ($passwordFlows.Count -eq 0) { $result += "| None | - |`n" }
    foreach ($flow in $passwordFlows) {
        $result += "| $(Get-MtSafeMarkdown $flow.displayName) | $(Get-MtSafeMarkdown $flow.id) |`n"
    }
    if ($unknownFlows.Count -gt 0) {
        $result += "`n**User flows with incomplete identity provider information ($($unknownFlows.Count)):**`n`n| User flow | User flow ID |`n| --- | --- |`n"
        foreach ($flow in $unknownFlows) {
            $result += "| $(Get-MtSafeMarkdown $flow.displayName) | $(Get-MtSafeMarkdown $flow.id) |`n"
        }
    }

    $result += "`n**Tenant authentication method policies:**`n`n| Method | State | Included targets | Excluded targets |`n| --- | --- | --- | --- |`n"
    foreach ($method in @(@{ Id = 'Email'; Name = 'Email OTP' }, @{ Id = 'Sms'; Name = 'SMS' })) {
        $policy = Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$($method.Id)" -ErrorAction Stop
        if ($null -eq $policy -or $policy.id -ne $method.Id) { throw "The $($method.Name) authentication method policy was not returned as expected." }
        $state = if ($policy.state -in @('enabled', 'disabled')) { [string]$policy.state } else { 'Unknown' }
        $targetText = foreach ($property in @('includeTargets', 'excludeTargets')) {
            if ($policy -is [System.Collections.IDictionary]) { $targets = $policy[$property] } else { $targets = $policy.$property }
            if ($null -eq $targets) {
                'Not returned'
            } elseif (@($targets).Count -eq 0) {
                'None'
            } else {
                $items = foreach ($target in $targets) {
                    if ($null -eq $target -or -not $target.id -or -not $target.targetType) {
                        'Incomplete target'
                    } else {
                        "$($target.targetType): $($target.id)"
                    }
                }
                $items -join ', '
            }
        }
        $result += "| $(Get-MtSafeMarkdown $method.Name) | $(Get-MtSafeMarkdown $state) | $(Get-MtSafeMarkdown $targetText[0]) | $(Get-MtSafeMarkdown $targetText[1]) |`n"
    }
    Add-MtTestResultDetail -Result $result -Investigate
    return $true
}
