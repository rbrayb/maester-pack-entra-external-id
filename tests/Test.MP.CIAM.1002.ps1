function Test-CiamSecurityGroupCreation {
    <#
    .SYNOPSIS
    Default users cannot create security groups in the external tenant.
    #>
    [MaesterTest(
        Id           = 'MP.CIAM.1002',
        Title        = 'Default users cannot create security groups',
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

    Test-CiamDefaultUserPermission -Permission allowedToCreateSecurityGroups
}
