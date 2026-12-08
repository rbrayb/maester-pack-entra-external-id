Review External ID user flows configured with the **Email with password** identity provider,
and the tenant's Email OTP and SMS authentication method policies. The report requests
**Investigate** and lists password-enabled flows. Flows without this provider are not listed;
flows with no providers or missing provider types are listed separately as incomplete. A separate
policy table shows each method's state and included and excluded target IDs and types. Missing
policy fields are shown as unknown or not returned, not assumed disabled or empty.

This is not an SSPR on/off check. Email with password is a prerequisite for customer password reset.
Policies are tenant-wide, not per-flow: group membership, user eligibility, registered methods,
branding, authentication approach and application behavior affect the actual experience. The report
does not resolve group memberships or prove a user can reset their password. SMS recovery requires a
registered phone method. Passwordless and federated identities may use other recovery experiences.

The test uses Microsoft Graph beta for user flows and v1.0 for policies. It requires
`EventListener.Read.All` and `Policy.Read.AuthenticationMethod`, plus appropriate delegated roles.
The documented policy APIs are unavailable in the China cloud. Graph errors are surfaced as errors.
The test is not applicable when no user flows are found.

#### Remediation action

1. Review the password-enabled flows and incomplete entries in the Entra admin center.
2. If customer SSPR is required, review Email OTP or SMS recovery policies and user targeting.
   For SMS, ensure users have registered a phone method.
3. Check the sign-in experience and test recovery using an appropriate customer account before
   changing shared user flows or authentication policies.

#### Related links

- [Enable self-service password reset for customers](https://learn.microsoft.com/entra/external-id/customers/how-to-enable-password-reset-customers)
- [List identity providers in a user flow](https://learn.microsoft.com/graph/api/onauthenticationmethodloadstartexternalusersselfservicesignup-list-identityproviders?view=graph-rest-beta)
- [Get Email OTP policy](https://learn.microsoft.com/graph/api/emailauthenticationmethodconfiguration-get?view=graph-rest-1.0)
- [Get SMS policy](https://learn.microsoft.com/graph/api/smsauthenticationmethodconfiguration-get?view=graph-rest-1.0)

<!--- Results --->
%TestResult%
