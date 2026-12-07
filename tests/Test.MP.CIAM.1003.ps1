function Test-CiamTenantCreation {
    <#
    .SYNOPSIS
    Default users cannot create additional tenants.
    #>
    [MaesterTest(
        Id           = 'MP.CIAM.1003',
        Title        = 'Default users cannot create tenants',
        Severity     = 'Medium',
        Product      = 'entra',
        Feature      = 'tenant',
        Area         = 'configuration',
        ResourceType = 'Tenant',
        Service      = 'Graph',
        TenantType   = 'External'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Test-CiamDefaultUserPermission -Permission allowedToCreateTenants
}
