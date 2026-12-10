Review client secrets on application registrations linked to External ID user flows.

This test reports linked application registrations with one or more configured client secrets as
**Investigate**. It includes expired secrets because it checks what is configured, not whether a secret is
currently in use. The test does not retrieve or display secret values. MP.EEID.1006 separately checks expiration.

Certificates can provide more secure client authentication than shared secrets because they avoid sharing a
password with the identity provider. Their private keys still need appropriate protection and rotation.
Federated credentials or managed identities may also be suitable, depending on the workload. A secret may be
necessary for an existing integration, so review the application before changing its credentials.

The result also requests investigation when a linked application registration or its client secret information
cannot be found; it does not claim that a missing registration has a secret. The test is skipped when no
applications are linked to user flows.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/), open **Entra ID** > **App registrations**.
2. Review each reported app's **Certificates & secrets** with its owner. Assess whether a certificate or another
   supported credential is suitable for the application.
3. Configure and test the replacement before removing an existing secret, and protect and rotate any credentials
   that remain in use. Investigate missing registrations or credential information separately.

#### Related links

- [Security fundamentals for external tenants](https://learn.microsoft.com/entra/external-id/customers/concept-security-customers)
- [Manage application credentials](https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials)

<!--- Results --->
%TestResult%
