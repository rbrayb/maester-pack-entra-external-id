Should not have inactive guest administrators

This test reviews Guest accounts in an External ID external tenant with an
active Microsoft Entra directory role assignment, including federated and
non-federated guests. It includes direct assignments and assignments inherited
through role-assignable groups. Member accounts are not included.

Accounts whose last successful sign-in is older than `MaximumInactiveDays`
(90 days by default) are flagged. The test reports **Investigate** when accounts
need review and passes when none do. The test reads
`signInActivity.lastSuccessfulSignInDateTime` from the account in this tenant;
it does not query detailed sign-in logs or another tenant's logs. If Graph
returns no successful sign-in timestamp, the account creation date is used as
a review signal, not definitive evidence of inactivity. Role IDs are shown in
the results so they can be resolved to their directory role names.

Review every finding carefully because these accounts have administrative
privileges. Confirm the account and role are still needed before removing the
role assignment or disabling the account.

#### Remediation action

1. In the [Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/UsersManagementMenuBlade/~/AllUsers), open **Users** and review the listed guest account.
2. Review its directory role assignment and whether it is direct or inherited through a role-assignable group.
3. Confirm with the account owner whether administrative access is still required.
4. Remove unnecessary role assignments or disable/remove the guest account according to your organization's process.

<!--- Results --->
%TestResult%
