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
| MP.EEID.2001 | Sign-up settings on External ID user flows |
| MP.EEID.2002 | Password-enabled user flows and tenant recovery method policies |

Change a setting in your `maester-config.json`:

```json
{
  "TestSettings": [
    { "Id": "MP.EEID.1004", "Parameters": { "MaximumInactiveDays": 7 } }
  ]
}
```

Some of these tests are labelled "Investigate" as the test can't tell if this is an error or not e.g. a user flow may not allow sign up but that could be by design.

