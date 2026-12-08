Review redirect URIs on application registrations linked to External ID user flows.

This test checks the web, single-page application (SPA), and mobile/desktop (public client) redirect URIs
on application registrations linked to user flows. It reports wildcard URIs, non-loopback HTTP URIs, malformed
URIs, and web or SPA URIs with a non-HTTP(S) scheme. Custom URI schemes for mobile and desktop applications
and HTTP loopback redirects are not flagged. A missing application registration is also reported for review.
Applications with no redirect URIs are not flagged: some authentication approaches do not use them.

Findings are marked **Investigate**, because an application owner must assess its use and impact before changes.
The check does not establish whether an HTTPS host is trusted or whether a loopback redirect is appropriate for
production. Review development redirects as well, even when they are not flagged. The test is skipped when no
applications are linked to user flows.

#### Remediation action

1. Open **Entra ID** > **App registrations** in the [Microsoft Entra admin center](https://entra.microsoft.com/).
2. For each reported application, review **Authentication** with the application owner. Remove unused redirects
   and replace unsafe entries with specific, appropriately secured URIs.
3. Test sign-in after changes and investigate linked applications whose registrations could not be found.

#### Related links

- [Redirect URI best practices and limitations](https://learn.microsoft.com/entra/identity-platform/reply-url)
- [List applications linked to a user flow](https://learn.microsoft.com/graph/api/authenticationconditionsapplications-list-includeapplications?view=graph-rest-beta)

<!--- Results --->
%TestResult%
