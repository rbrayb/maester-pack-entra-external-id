Review self-service sign-up settings for user flows in an External ID tenant. The report requests
**Investigate** and shows separate tables for flows with sign-up on and off. Flows for which the
setting is not returned as a Boolean appear in a separate unknown table, not in the off table.

This is an inventory of the `isSignUpAllowed` setting on authentication event user flows, not a
check of effective access or proof that a user can or cannot sign up. Identity providers and other
conditions can affect the actual experience. The test uses the Microsoft Graph beta API, which can
change, and requires `EventListener.Read.All`. Graph errors are reported as errors rather than as
sign-up being off. The test is not applicable when no user flows are found.

#### Remediation action

1. Review each flow's sign-up setting against the intended user experience.
2. Investigate unknown settings in the Entra admin center before making changes.
3. If a change is needed, update the user flow and verify sign-up and sign-in. A flow can be shared.

#### Related links

- [External ID user flow sign-up handler](https://learn.microsoft.com/graph/api/resources/oninteractiveauthflowstartexternalusersselfservicesignup?view=graph-rest-beta)
- [List authentication events flows](https://learn.microsoft.com/graph/api/identitycontainer-list-authenticationeventsflows?view=graph-rest-beta)

<!--- Results --->
%TestResult%
