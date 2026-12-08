function Connect-EeidSample {
    <#
    .SYNOPSIS
    Connects to the demo sample service, which is not a real service: it keeps the settings it is given.

    .DESCRIPTION
    Connect-Maester -Service EEID.Sample calls it. Its parameters come from -ServiceSetting, from
    Connections.EEID.Sample in maester-config.json, or from MAESTER_EEID_SAMPLE_<NAME> environment variables,
    for example: Connect-Maester -Service EEID.Sample -ServiceSetting @{ Tenant = 'contoso'; MfaRequired = $false }
    #>
    [CmdletBinding()]
    param(
        [string] $Tenant = 'contoso',

        [bool] $MfaRequired = $true
    )

    Set-MtConnectionState -Value @{ Tenant = $Tenant; Settings = @{ MfaRequired = $MfaRequired } } -Tenant $Tenant -Account "admin@$Tenant.example"
}

function Test-EeidSample {
    <#
    .SYNOPSIS
    Returns $true when Connect-EeidSample has run in this session. Tests that need EEID.Sample are skipped otherwise.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    [bool](Get-MtConnectionState)
}

function Disconnect-EeidSample {
    <#
    .SYNOPSIS
    Forgets the demo sample connection.
    #>
    [CmdletBinding()]
    param()

    Clear-MtConnectionState
}
