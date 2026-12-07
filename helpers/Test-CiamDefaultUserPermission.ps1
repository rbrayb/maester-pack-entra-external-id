function Test-CiamDefaultUserPermission {
    <#
    .SYNOPSIS
    Checks a default-user permission only in an Entra External ID customer tenant.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('allowedToCreateApps', 'allowedToCreateSecurityGroups', 'allowedToCreateTenants')]
        [string] $Permission
    )

    $organizations = @(Invoke-MtGraphRequest -RelativeUri 'organization' -Select id, tenantType -ErrorAction Stop)
    if ($organizations.Count -ne 1 -or [string]::IsNullOrWhiteSpace($organizations[0].tenantType)) {
        throw 'Microsoft Graph did not return a single organization with a tenantType.'
    }
    if ($organizations[0].tenantType -ne 'CIAM') {
        Add-MtTestResultDetail -SkippedBecause NotApplicable -Result 'This check applies only to Entra External ID customer tenants (tenantType CIAM), not workforce or Azure AD B2C tenants.'
        return
    }

    $policy = Invoke-MtGraphRequest -RelativeUri 'policies/authorizationPolicy' -ErrorAction Stop
    $value = $policy.defaultUserRolePermissions.$Permission
    if ($value -isnot [bool]) {
        throw "Microsoft Graph did not return a Boolean defaultUserRolePermissions.$Permission."
    }

    $passed = $value -eq $false
    $summary = if ($passed) { 'Default users do not have this permission.' } else { 'Default users have this permission. Restrict it to explicitly authorized administrators or roles.' }
    Add-MtTestResultDetail -Result "$summary`n`n| Permission | Actual | Expected |`n| --- | --- | --- |`n| $Permission | $value | False |"
    return $passed
}
