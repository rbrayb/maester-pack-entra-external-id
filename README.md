# Maester pack for Entra External ID

Read-only [Maester](https://maester.dev/) checks for Microsoft Entra External ID customer (CIAM) tenants.
Requires Maester 3.0 or later.

## Checks

| ID | Requirement |
| --- | --- |
| MP.CIAM.1001 | Default users cannot register applications |
| MP.CIAM.1002 | Default users cannot create security groups |
| MP.CIAM.1003 | Default users cannot create tenants |

These are tenant-wide authorization hardening checks, not a complete CIAM security assessment.
They do not assess customer sign-up flows, MFA, Conditional Access, or permissions granted by explicit
role assignments. Review the impact on your administrators and developers before applying remediation.

Every check first reads `organization.tenantType`. Only `CIAM` is supported; workforce (`AAD`) and legacy
Azure AD B2C (`AAD B2C`) tenants are **Skipped / NotApplicable**, not passed. A disconnected Graph service
is skipped by Maester. Missing/malformed settings or failed Graph requests produce **Error**, never a pass.
An explicitly disabled permission passes; an enabled permission fails.

## Connect and run

Install Maester and its Microsoft Graph authentication prerequisite, then:

```powershell
Import-Module Maester
Install-MtPack rbrayb/maester-pack-entra-external-id
# Confirm the pack code CIAM when prompted.

# Use the external tenant ID, not your workforce tenant ID.
Connect-MgGraph -TenantId '<external-tenant-id>' -Scopes 'Organization.Read.All', 'Policy.Read.All'
Invoke-Maester -Pack CIAM -SkipBuiltIn
```

The manifest declares two read-only Microsoft Graph permissions, requiring administrator consent:

- `Organization.Read.All`: read the tenant type.
- `Policy.Read.All`: read the tenant's authorization policy.

Use an account with permission to read these settings (for example, Global Reader); consent alone does not
grant the signed-in user an administrative role. Existing app-only Graph sessions can also be used with the
equivalent application permissions. No custom connector or write permission is needed.

All data comes from Microsoft Graph v1.0: `organization?$select=id,tenantType` and
`policies/authorizationPolicy`. Maester caches these reads for the run. The pack never changes your tenant.
Each check's companion documentation explains its setting and remediation.

## Validate locally

From the repository folder, with Maester 3.0 imported:

```powershell
Test-MtPack .
Invoke-MtTest -Path .
```

Without a Graph connection, the second command should return three skipped checks. To evaluate live settings,
connect to an external tenant first as shown above. The **Check pack** workflow validates the pack and its
native test metadata, then uses offline Graph fixtures to check passing, failing, skipped, and error behavior.
These regression checks do not authenticate or modify a tenant. They are inline in the workflow because
Maester packs permit only function definitions at the top level of PowerShell files.

## References

- [Organization and tenant types](https://learn.microsoft.com/graph/api/resources/organization?view=graph-rest-1.0)
- [Read authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-get?view=graph-rest-1.0)
- [Default user role permissions](https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions?view=graph-rest-1.0)
- [Security policy](SECURITY.md)

## Versions and releases

`Install-MtPack <owner>/<repository>` installs the newest GitHub release of a pack. A repository with no release
installs its default branch instead. A copy of this repository has two ways to ship new versions:

- **Track the default branch (the default).** Push to `main` and that is what people install and update to. Nothing
  to set up; raise `Version` in `maester-pack.json` yourself when you want people to see a new number.
- **Publish releases.** Each merged pull request gets the next version and a release, so people install a fixed
  version and see what changed. Once a repository has one release, installs follow releases and ignore `main`.

To publish releases, as an admin of the repository:

1. Turn on the two workflows that do it (they do nothing until this variable is set):

   ```bash
   gh variable set PACK_RELEASES --body true -R <owner>/<repository>
   ```

2. Protect `main`, so every change comes through a pull request that is up to date, has its conversations
   resolved, passes the pack check and is squash-merged (force pushes and deleting `main` are blocked):

   ```bash
   gh api repos/<owner>/<repository>/contents/.github/rulesets/main.json -H "Accept: application/vnd.github.raw" |
     gh api --method POST repos/<owner>/<repository>/rulesets --input -
   ```

   No approval is required, so a maintainer can merge their own pull request; raise
   `required_approving_review_count` in [.github/rulesets/main.json](.github/rulesets/main.json) when the
   repository has more than one maintainer.

3. Optionally create the labels `release:major`, `release:minor`, `release:patch` and `release:none`.

Then every pull request carries the next version. [bump-version.yml](.github/workflows/bump-version.yml) sets
`Version` in `maester-pack.json` one step above the version on `main` and turns `## Unreleased` in
[CHANGELOG.md](CHANGELOG.md) into that version, and pushes that commit to the pull request (pull before you push
to it again). The label picks the part to raise: `release:major`, `release:minor`, `release:patch` (the default,
also when there is no label) or `release:none`; changing the label changes the version. Write what changed under
`## Unreleased` as part of the pull request. A pull request from a fork gets no version commit: its author (or
the maintainer, before merging) raises `Version` and the changelog heading by hand.

Merging publishes the release. [release.yml](.github/workflows/release.yml) runs on each push to `main`, and when
there is no release for the version in `maester-pack.json` yet, it tags the commit `v<Version>` and publishes a
release with that version's changelog section as its notes. A pull request labelled `release:none` keeps the
version, so its merge publishes nothing once that version has a release. To publish the version already on `main`, run the Release workflow by
hand from the Actions tab. `Install-MtPack` offers a new release once it is older than the install cooldown.

This repository tracks its default branch: `PACK_RELEASES` is not set, so the two workflows do nothing here and
`Install-MtPack rbrayb/maester-pack-entra-external-id` installs `main`. `Version` in `maester-pack.json` is raised by hand.

## Files

| Path | What it is |
| --- | --- |
| `maester-pack.json` | The manifest: identity, version, suite, helpers and read-only Graph permissions |
| `tests/` | The suite: `suite.json`, and one `Test.<ID>.ps1` and `Test.<ID>.md` per test |
| `helpers/` | Shared CIAM tenant guard and authorization-policy validation |
| `.github/workflows/check-pack.yml` | Pack validation and offline regression checks |
