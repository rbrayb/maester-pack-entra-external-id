function Test-MtExternalIdentityInactiveGuestAdmin {
	<#
		.SYNOPSIS
			Lists non-federated guest accounts with active directory role assignments whose
			last successful sign-in, or creation date when none is recorded, is stale.
	#>
	[MaesterTest(
		Id                 = 'MP.EEID.4003',
		Title              = 'Should not have inactive non-federated guest administrators',
		Product            = 'entra',
		Feature            = 'external-identities',
		Area               = 'external-access',
		ResourceType       = 'User',
		Severity           = 'Medium',
		UserImpact         = 'Medium',
		ImplementationCost = 'Low',
		Mitre              = 'T1078.004',
		Service            = 'Graph',
		Permission         = ('Graph:Scope:User.Read.All', 'Graph:Scope:AuditLog.Read.All', 'Graph:Scope:RoleManagement.Read.Directory', 'Graph:Scope:GroupMember.Read.All'),
		TenantType         = 'External',
		Lifecycle          = 'Preview',
		Author             = 'rbrayb',
		Tag                = 'Guests'
	)]
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		# Guest administrators older than this many days without a successful sign-in are flagged.
		[ValidateRange(1, 3650)]
		[int] $MaximumInactiveDays = 90
	)

	try {
		$guests = @(Invoke-MtGraphRequest -ApiVersion v1.0 -RelativeUri 'users' `
				-Filter "userType eq 'Guest'" `
				-Select 'id,displayName,userPrincipalName,mail,createdDateTime,signInActivity,identities,userType' `
				-ErrorAction Stop)
		$roleAssignments = @(Invoke-MtGraphRequest -ApiVersion v1.0 `
				-RelativeUri 'roleManagement/directory/roleAssignments?$select=principalId,roleDefinitionId&$expand=principal($select=id)' `
				-ErrorAction Stop)
	} catch {
		if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
			Add-MtTestResultDetail -SkippedBecause NotAuthorized
		} else {
			Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
		}
		return $null
	}

	$guestById = @{}
	foreach ($guest in $guests) {
		if ($guest.userType -ne 'Guest' -or @($guest.identities | Where-Object { $_.signInType -eq 'federated' }).Count -gt 0) { continue }
		$guestById[[string]$guest.id] = $guest
	}

	$adminRoleIdsByGuest = @{}
	$roleAssignedGroupIds = @($roleAssignments | Where-Object {
			$_.principal.'@odata.type' -eq '#microsoft.graph.group'
		} | ForEach-Object { [string]$_.principalId } | Sort-Object -Unique)

	foreach ($assignment in $roleAssignments) {
		$principalId = [string]$assignment.principalId
		if ($guestById.ContainsKey($principalId)) {
			if (-not $adminRoleIdsByGuest.ContainsKey($principalId)) { $adminRoleIdsByGuest[$principalId] = [System.Collections.Generic.List[string]]::new() }
			$adminRoleIdsByGuest[$principalId].Add([string]$assignment.roleDefinitionId)
		}
	}

	foreach ($groupId in $roleAssignedGroupIds) {
		try {
			$groupUsers = @(Invoke-MtGraphRequest -ApiVersion v1.0 `
					-RelativeUri "groups/$groupId/transitiveMembers/microsoft.graph.user" `
					-Select 'id,userType' -ErrorAction Stop)
		} catch {
			if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
				Add-MtTestResultDetail -SkippedBecause NotAuthorized
			} else {
				Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
			}
			return $null
		}

		foreach ($groupUser in $groupUsers) {
			$userId = [string]$groupUser.id
			if ($groupUser.userType -eq 'Guest' -and $guestById.ContainsKey($userId)) {
				foreach ($assignment in $roleAssignments | Where-Object { [string]$_.principalId -eq $groupId }) {
					if (-not $adminRoleIdsByGuest.ContainsKey($userId)) { $adminRoleIdsByGuest[$userId] = [System.Collections.Generic.List[string]]::new() }
					$adminRoleIdsByGuest[$userId].Add([string]$assignment.roleDefinitionId)
				}
			}
		}
	}

	$adminGuests = @($adminRoleIdsByGuest.Keys | ForEach-Object { $guestById[$_] })
	$now = [datetime]::UtcNow
	$cutoff = $now.AddDays(-$MaximumInactiveDays)
	$adminActivity = foreach ($guest in $adminGuests) {
		if (-not $guest.createdDateTime) { throw "Guest administrator '$($guest.id)' was returned without createdDateTime; inactivity cannot be evaluated." }

		$lastSuccessfulSignIn = $guest.signInActivity.lastSuccessfulSignInDateTime
		$activityDate = if ($lastSuccessfulSignIn) {
			([datetimeoffset]$lastSuccessfulSignIn).UtcDateTime
		} else {
			([datetimeoffset]$guest.createdDateTime).UtcDateTime
		}

		[pscustomobject]@{
			Guest             = $guest
			ActivityDate      = $activityDate
			ActivityDateBasis = if ($lastSuccessfulSignIn) { 'Last successful sign-in' } else { 'Account created; no successful sign-in recorded' }
			DaysInactive      = [math]::Floor(($now - $activityDate).TotalDays)
			RoleIds           = @($adminRoleIdsByGuest[[string]$guest.id] | Sort-Object -Unique)
		}
	}

	$inactiveAdmins = @($adminActivity | Where-Object { $_.ActivityDate -lt $cutoff })

	if ($adminGuests.Count -eq 0) {
		$testResultMarkdown = 'No non-federated guest accounts with active directory role assignments were found.'
	} elseif ($inactiveAdmins.Count -eq 0) {
		$testResultMarkdown = "No non-federated guest administrators have been inactive for more than $MaximumInactiveDays day(s)."
	} else {
		$rows = $inactiveAdmins | Sort-Object ActivityDate | ForEach-Object {
			$guest = $_.Guest
			$email = @($guest.mail, $guest.userPrincipalName) | Where-Object { $_ } | Select-Object -First 1
			$activityDate = $_.ActivityDate.ToString('yyyy-MM-dd')
			$roles = $_.RoleIds -join ', '
			"| $(Get-MtSafeMarkdown $guest.displayName) | $(Get-MtSafeMarkdown $email) | $(Get-MtSafeMarkdown $roles) | $activityDate | $($_.ActivityDateBasis) | $($_.DaysInactive) |"
		}
		$testResultMarkdown = "**Non-federated guest administrators inactive for more than $MaximumInactiveDays day(s) ($($inactiveAdmins.Count) of $($adminGuests.Count)):**`n`n" +
			"| Display name | Email | Directory role IDs | Last activity date | Date basis | Days inactive |`n| --- | --- | --- | --- | --- | --- |`n" + ($rows -join "`n")
	}

	Add-MtTestResultDetail -Result $testResultMarkdown

	return $inactiveAdmins.Count -eq 0
}
