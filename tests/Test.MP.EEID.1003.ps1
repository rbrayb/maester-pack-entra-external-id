function Test-EeidInvestigate {
    <#
    .SYNOPSIS
    A test whose result needs a person to look at it.
    #>
    [MaesterTest(
        Id           = 'MP.EEID.1003',
        Title        = 'Demo: a result to investigate',
        Severity     = 'Medium',
        Product      = 'Demo',
        Feature      = 'results',
        Area         = 'examples',
        ResourceType = 'Tenant'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Add-MtTestResultDetail -Investigate -Result 'Maester cannot decide this one. A person should look at it.'
    $false
}
