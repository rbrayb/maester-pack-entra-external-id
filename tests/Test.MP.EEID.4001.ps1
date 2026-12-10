function Test-MtExternalIdentityPendingGuestInvitation {
    <#
        .SYNOPSIS
            Lists guest users whose invitation has not yet been redeemed
            (externalUserState 'PendingAcceptance') for longer than a configurable
            threshold.
    #>
    [MaesterTest(
        Id                 = 'MP.EEID.4001',
        Title              = 'Should not have guest invitations pending acceptance beyond the configured threshold',
        Product            = 'entra',
        Feature            = 'external-identities',
        Area               = 'external-access',
        ResourceType       = 'User',
        Severity           = 'Low',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'T1078.004',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:User.Read.All'),
        Lifecycle          = 'Preview',
        Author             = ('rbrayb'),
        Tag                = ('Guests')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Pending invitations older than this many days are flagged.
        [ValidateRange(1, 3650)]
        [int] $MaximumPendingDays = 30
    )

    try {
        $guests = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'users' `
                -Filter "userType eq 'Guest'" `
                -Select 'id,displayName,userPrincipalName,mail,externalUserState,externalUserStateChangeDateTime' `
                -ConsistencyLevel eventual -ErrorAction Stop)
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized
        } else {
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
        }
        return $null
    }

    $now = [datetime]::UtcNow
    $cutoff = $now.AddDays(-$MaximumPendingDays)
    $pendingGuests = @($guests | Where-Object { $_.externalUserState -eq 'PendingAcceptance' })
    $unknownPendingGuests = @($pendingGuests | Where-Object { -not $_.externalUserStateChangeDateTime })
    $stalePendingGuests = @($pendingGuests | Where-Object {
            $_.externalUserStateChangeDateTime -and ([datetimeoffset]$_.externalUserStateChangeDateTime).UtcDateTime -lt $cutoff
        } -ErrorAction Stop)

    if ($guests.Count -eq 0) {
        $testResultMarkdown = "No guest users found in this tenant."
    } elseif ($stalePendingGuests.Count -eq 0) {
        $testResultMarkdown = "No guest invitations with a known pending-since date have been pending acceptance for more than $MaximumPendingDays day(s)."
    } else {
        $rows = $stalePendingGuests | Sort-Object { ([datetimeoffset]$_.externalUserStateChangeDateTime).UtcDateTime } | ForEach-Object {
            $email = @($_.mail, $_.userPrincipalName) | Where-Object { $_ } | Select-Object -First 1
            $pendingSince = ([datetimeoffset]$_.externalUserStateChangeDateTime).UtcDateTime
            $daysPending = [math]::Floor(($now - $pendingSince).TotalDays)
            "| $(Get-MtSafeMarkdown $_.displayName) | $(Get-MtSafeMarkdown $email) | $($pendingSince.ToString('yyyy-MM-dd')) | $daysPending |"
        }
        $testResultMarkdown = "**Guest invitations pending acceptance for more than $MaximumPendingDays day(s) ($($stalePendingGuests.Count) of $($guests.Count)):**`n`n" +
            "| Display name | Email | Pending since (UTC) | Days pending |`n| --- | --- | --- | --- |`n" + ($rows -join "`n")
    }

    if ($unknownPendingGuests.Count -gt 0) {
        $rows = $unknownPendingGuests | ForEach-Object {
            $email = @($_.mail, $_.userPrincipalName) | Where-Object { $_ } | Select-Object -First 1
            "| $(Get-MtSafeMarkdown $_.displayName) | $(Get-MtSafeMarkdown $email) | $(Get-MtSafeMarkdown $_.id) |"
        }
        $testResultMarkdown += "`n`n**Pending guests with an unknown pending-since date ($($unknownPendingGuests.Count)):** Review these guests; their pending duration cannot be determined.`n`n" +
            "| Display name | Email | User ID |`n| --- | --- | --- |`n" + ($rows -join "`n")
    }

    Add-MtTestResultDetail -Result $testResultMarkdown -Investigate:($unknownPendingGuests.Count -gt 0 -and $stalePendingGuests.Count -eq 0)

    return $stalePendingGuests.Count -eq 0
}
