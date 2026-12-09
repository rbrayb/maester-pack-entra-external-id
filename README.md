![Entra External ID Security](assets/EEID-banner.png)

# Entra External ID Security

A [Maester Pack](https://maester.dev/docs/next/packs) for Entra External ID security assessments.

## Try it

```powershell
Install-MtPack rbrayb/maester-pack-entra-external-id
Invoke-Maester -Pack EEID -SkipBuiltIn
```

To confirm the install, type the pack's code, `EEID`. `-Pack EEID` runs this pack, including its long-running
test, and `-SkipBuiltIn` leaves out Maester's own tests. Run it in a console that is large enough for
the full-screen dashboard to see the live progress.

```powershell
Connect-Maester -Service EEID.Sample
# or, to see it fail:
Connect-Maester -Service EEID.Sample -ServiceSetting @{ MfaRequired = $false }
```

| ID | What it checks |
| --- | --- |
| MP.EEID.1001 | Application registrations' sign-in audience |
| MP.EEID.1002 | Redirect URIs on applications linked to user flows |
| MP.EEID.1003 | Client secrets on applications linked to user flows |
| MP.EEID.1004 | Recent sign-in activity for applications linked to user flows |
| MP.EEID.1005 | Microsoft Graph `User.Read` admin consent for linked applications |
| MP.EEID.1006 | Expired or expiring credentials on linked applications |
| MP.EEID.2001 | Sign-up settings on External ID user flows |
| MP.EEID.2002 | Password-enabled user flows and tenant recovery method policies |
| MP.EEID.2003 | User flows linked to at least one application |
| MP.EEID.2004 | At least one External ID user flow is configured |
| MP.EEID.2005 | Custom OIDC identity providers linked to user flows |
| MP.EEID.3002 | Users with an "Unknown" display name |
| MP.EEID.4001 | Guest invitations pending acceptance beyond the configured threshold |
| MP.EEID.4002 | Federated Guest accounts in an External tenant inactive beyond the configured threshold |
| MP.EEID.4003 | Non-federated Guest administrators inactive beyond the configured threshold |

Change a setting in your `maester-config.json`:

```json
{
  "TestSettings": [
    { "Id": "MP.EEID.1004", "Parameters": { "MaximumInactiveDays": 7 } },
    { "Id": "MP.EEID.4002", "Parameters": { "MaximumInactiveDays": 90 } },
    { "Id": "MP.EEID.4003", "Parameters": { "MaximumInactiveDays": 90 } }
  ]
}
```

Some of these tests are labelled "Investigate" as the test can't tell if this is an error or not e.g. a user flow may not allow sign up but that could be by design.

The tests are divided into categories as follows:



| Number range | Type        |
| ------------ | ----------- |
| 1001 - 1999  | Application |
| 2001 - 2999  | User flow   |
| 3001 - 3999  | Local users |
| 4001 - 4999  | Guest users |

