function Test-CiamApplicationRegistration {
    <#
    .SYNOPSIS
    Default users cannot register applications in the external tenant.
    #>
    [MaesterTest(
        Id           = 'MP.CIAM.1001',
        Title        = 'Default users cannot register applications',
        Severity     = 'High',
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

    Test-CiamDefaultUserPermission -Permission allowedToCreateApps
}
