Should not have inactive federated guest accounts beyond the configured threshold

This test reviews accounts with `userType` set to `Guest` in an External ID
external tenant, and includes only accounts whose `identities` property
contains a federated sign-in identity. These guest accounts are typically
created automatically when users sign up through a federated identity
provider, rather than through an invitation. Member accounts are not included.
The test does not rely on the `#EXT#` UPN pattern. Accounts whose last
successful sign-in is older than `MaximumInactiveDays` (90 days by default)
are flagged. The test reports **Investigate** when accounts need review and
passes when none do.

The test reads `signInActivity.lastSuccessfulSignInDateTime` from each guest
account's object in the external tenant; it does not query detailed sign-in
logs or the user's home-tenant logs. If Microsoft Graph does not return a
successful sign-in timestamp, the account creation date is used instead.

The `lastSuccessfulSignInDateTime` property is not backfilled for sign-ins
before it became available. Therefore, a missing timestamp does not prove that
a guest has never signed in; the creation-date fallback is a signal to review,
not definitive evidence of inactivity. The property is a summary timestamp,
not a detailed sign-in record. Confirm activity using the appropriate logs and
account context before disabling or removing a guest account.

#### Remediation action

1. In the [Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/UsersManagementMenuBlade/~/AllUsers), open **Users**.
2. Review each guest account listed, including whether the date is based on the last successful sign-in or account creation.
3. Confirm with the account owner whether the guest account is still needed.
4. Disable or remove the guest account if it is no longer needed, following your organization's lifecycle process.

<!--- Results --->
%TestResult%
