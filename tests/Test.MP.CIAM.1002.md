Checks that `defaultUserRolePermissions.allowedToCreateSecurityGroups` is `false` in the external
tenant's authorization policy. Restricting group creation reduces unmanaged directory objects.
This tests the default role, not the permissions of explicitly assigned administrators.

It applies only to Entra External ID customer tenants (`tenantType = CIAM`).

#### Remediation action

Switch to the external tenant in the Microsoft Entra admin center. Under **Entra ID > Groups > General**,
set **Users can create security groups in Azure portals, API or PowerShell** to **No**.
Keep group creation with authorized administrators.

If the setting is not exposed in the external tenant's portal, an authorized administrator can update only
`defaultUserRolePermissions.allowedToCreateSecurityGroups` to `false` through the authorization policy API,
preserving all other settings. This pack does not perform updates.

#### Related links

- [Default user role permissions](https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions?view=graph-rest-1.0)
- [Update authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-update?view=graph-rest-1.0)

<!--- Results --->
%TestResult%
