function Test-MtExternalIdentityInactiveFederatedGuest {
	<#
		.SYNOPSIS
			Lists federated guest accounts whose last successful sign-in, or creation date when no
			successful sign-in is recorded, is older than a configurable threshold.
	#>
	[MaesterTest(
		Id                 = 'MP.EEID.4002',
		Title              = 'Should not have inactive federated guest accounts beyond the configured threshold',
		Product            = 'entra',
		Feature            = 'external-identities',
		Area               = 'external-access',
		ResourceType       = 'User',
		Severity           = 'Low',
		UserImpact         = 'Low',
		ImplementationCost = 'Low',
		Mitre              = 'T1078.004',
		Service            = 'Graph',
		Permission         = ('Graph:Scope:User.Read.All', 'Graph:Scope:AuditLog.Read.All'),
		TenantType         = 'External',
		Lifecycle          = 'Preview',
		Author             = 'rbrayb',
		Tag                = 'Guests'
	)]
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		# Federated guest accounts older than this many days without a successful sign-in are flagged.
		[ValidateRange(1, 3650)]
		[int] $MaximumInactiveDays = 90
	)

	try {
		$users = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'users' `
				-Filter "userType eq 'Guest'" `
				-Select 'id,displayName,userPrincipalName,mail,createdDateTime,signInActivity,identities,userType' `
				-ErrorAction Stop)
	} catch {
		if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
			Add-MtTestResultDetail -SkippedBecause NotAuthorized
		} else {
			Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
		}
		return $null
	}

	$federatedUsers = @($users | Where-Object {
			$_.userType -eq 'Guest' -and @($_.identities | Where-Object { $_.signInType -eq 'federated' }).Count -gt 0
		})

	$now = [datetime]::UtcNow
	$cutoff = $now.AddDays(-$MaximumInactiveDays)
	$userActivity = foreach ($user in $federatedUsers) {
		if (-not $user.createdDateTime) { throw "Federated user '$($user.id)' was returned without createdDateTime; inactivity cannot be evaluated." }

		$lastSuccessfulSignIn = $user.signInActivity.lastSuccessfulSignInDateTime
		$activityDate = if ($lastSuccessfulSignIn) {
			([datetimeoffset]$lastSuccessfulSignIn).UtcDateTime
		} else {
			([datetimeoffset]$user.createdDateTime).UtcDateTime
		}

		[pscustomobject]@{
			User              = $user
			ActivityDate      = $activityDate
			ActivityDateBasis = if ($lastSuccessfulSignIn) { 'Last successful sign-in' } else { 'Account created; no successful sign-in recorded' }
			DaysInactive      = [math]::Floor(($now - $activityDate).TotalDays)
		}
	}

	$inactiveUsers = @($userActivity | Where-Object { $_.ActivityDate -lt $cutoff })

	if ($federatedUsers.Count -eq 0) {
		$testResultMarkdown = 'No federated guest accounts found in this tenant.'
	} elseif ($inactiveUsers.Count -eq 0) {
		$testResultMarkdown = "No federated guest accounts have been inactive for more than $MaximumInactiveDays day(s)."
	} else {
		$rows = $inactiveUsers | Sort-Object ActivityDate | ForEach-Object {
			$user = $_.User
			$email = @($user.mail, $user.userPrincipalName) | Where-Object { $_ } | Select-Object -First 1
			$activityDate = $_.ActivityDate.ToString('yyyy-MM-dd')
			"| $(Get-MtSafeMarkdown $user.displayName) | $(Get-MtSafeMarkdown $email) | $activityDate | $($_.ActivityDateBasis) | $($_.DaysInactive) |"
		}
		$testResultMarkdown = "**Federated guest accounts inactive for more than $MaximumInactiveDays day(s) ($($inactiveUsers.Count) of $($federatedUsers.Count)):**`n`n" +
			"| Display name | Email | Last activity date | Date basis | Days inactive |`n| --- | --- | --- | --- | --- |`n" + ($rows -join "`n")
	}

	Add-MtTestResultDetail -Result $testResultMarkdown -Investigate:($inactiveUsers.Count -gt 0)

	return $true
}
