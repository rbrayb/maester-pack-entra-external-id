Should not have guest invitations pending acceptance beyond the configured threshold

When a guest is invited to a tenant, their account is created immediately
but remains in `externalUserState = PendingAcceptance` until the invited
user actually redeems the invitation by signing in. If a guest never
redeems their invitation, the account remains in `PendingAcceptance` until it
is redeemed or the guest account is removed. The pending account adds clutter
and may need review if access is no longer required.

This test lists every guest user (`userType eq 'Guest'`) whose invitation
has been in `PendingAcceptance` state for longer than `MaximumPendingDays` (default
30 days). It measures the current pending period using
`externalUserStateChangeDateTime`, including after a redemption reset, rather
than using the age of the guest account.

Pending guests without a state-change timestamp are listed for review because
their pending duration is unknown. The result is **Investigate** if these are
the only findings; known stale invitations still cause the test to fail.

#### Remediation action

1. In the [Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/UsersManagementMenuBlade/~/AllUsers), open **Users**.
2. Locate each guest listed in the results below.
3. Either resend the invitation if access is still needed, or remove the guest account if it is no longer required.

<!--- Results --->
%TestResult%
