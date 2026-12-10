Review custom OIDC identity providers not linked to a user flow

This test lists custom OpenID Connect (OIDC) identity providers that are not
referenced by any External ID user flow. Findings are marked **Investigate**,
not failed: an unlinked provider can still be used to redeem invitations when
an application supplies `domain_hint`. The test cannot determine whether a
provider is used for invitation redemption or whether it is no longer needed.

The check uses the Microsoft Graph beta `oidcIdentityProvider` resource type.
Built-in and social identity providers are excluded. If no custom OIDC
providers exist, the test is skipped as not applicable.

#### Review action

1. In the [Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/CustomAuthenticationExtensionsMenuBlade/~/UserFlows), open **External Identities > All identity providers**.
2. Review each listed provider's intended use, including invitation redemption.
3. If the provider is intended for self-service sign-up or sign-in, link it to the appropriate user flow.
4. Remove it only after confirming it is no longer needed.

#### Related links

- [Configure a custom OIDC identity provider](https://learn.microsoft.com/entra/external-id/customers/how-to-custom-oidc-federation-customers)

<!--- Results --->
%TestResult%
