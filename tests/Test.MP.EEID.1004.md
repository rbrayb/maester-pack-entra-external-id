Review sign-in activity for application registrations linked to External ID user flows.

This test requests **Investigate** for linked applications with no recent reported client activity,
or no client activity timestamp in Microsoft's service principal sign-in activity preview report.
It also reports linked application IDs for which no local application registration was found,
without claiming that they are inactive. Applications linked to more than one flow are evaluated
once. The test is not applicable when no applications are in scope.

The `MaximumInactiveDays` parameter defaults to 7 days and accepts 1 to 365 days. Configure it in the
Maester run configuration, for example:

```json
{
  "TestSettings": [
    { "Id": "MP.EEID.1004", "Parameters": { "MaximumInactiveDays": 7 } }
  ]
}
```

The preview report's delegated-client and application-authentication-client timestamps are checked;
resource-only activity is excluded. Its timestamps can include incomplete sign-ins that do not appear
in sign-in logs or represent successful authentication, and some activity can be misclassified.
The report may not contain complete activity for the requested period, and does not check archived
logs or application-specific telemetry. A missing or old timestamp does not prove that an app is
unused; review it with its owner before changing anything.

Reading the preview report requires `AuditLog.Read.All` and an appropriate delegated role. Microsoft
documents the API for the global cloud only. The general usage report guidance lists an Entra ID P1
or P2 license, but does not clarify how that prerequisite applies to External ID tenants, which use
MAU-based billing. Verify report availability for your tenant; access or API errors are surfaced
rather than treated as absence of activity. The test reads all pages of the tenant-wide report.
When it is the only test being run, overall progress remains at 0% until it completes.

#### Remediation action

1. Review the tenant's sign-in log retention and the requested lookback period.
2. Check application-specific and archived logs with the application owner, including less frequent
   use and other activity types, before deciding whether an app is unused.
3. Investigate missing application registrations separately and confirm the user-flow link before
   removing anything.

#### Related links

- [Service principal sign-in activity API](https://learn.microsoft.com/graph/api/reportroot-list-serviceprincipalsigninactivities?view=graph-rest-beta)
- [Service principal sign-in activity report](https://learn.microsoft.com/entra/identity/monitoring-health/concept-usage-insights-report#service-principal-sign-in-activity-preview)
- [Microsoft Entra data retention](https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention)

<!--- Results --->
%TestResult%
