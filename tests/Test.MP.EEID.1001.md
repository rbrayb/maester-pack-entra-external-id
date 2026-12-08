Application registrations should use the single-tenant sign-in audience.

This test checks every application registration in the Entra External ID tenant. It marks the result as
**Investigate** and reports registrations whose `signInAudience` is not `AzureADMyOrg`, including registrations
where the audience was not returned. It does not evaluate enterprise applications (service principals). If there
are no application registrations, the test is skipped as not applicable.

`AzureADMyOrg` limits the supported account type to users and guests in the application's tenant. A different
account type can be appropriate for an application intentionally serving users in other tenants or personal
Microsoft accounts. Review the application's requirements before changing its audience: restricting it can
prevent existing users or integrations from signing in.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/), open **Entra ID** > **App registrations**.
2. Open each reported application and review its supported account types (under Authentication/Supported accounts) with its owner.
3. Where the application is intended to serve only this tenant, change the supported account types to
   **Single tenant only** and verify that the application and its integrations still work. Investigate
   applications where the sign-in audience was not returned before making changes.

#### Related links

- [Register an application and choose supported account types](https://learn.microsoft.com/entra/identity-platform/quickstart-register-app)
- [Microsoft Graph application resource: signInAudience](https://learn.microsoft.com/graph/api/resources/application?view=graph-rest-1.0#properties)

<!--- Results --->
%TestResult%
