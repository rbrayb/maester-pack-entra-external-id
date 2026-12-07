Checks that `defaultUserRolePermissions.allowedToCreateTenants` is `false` in the external tenant's
authorization policy. Additional tenants should be created through a controlled administrative process.
Users explicitly assigned a role such as Tenant Creator can still create tenants.

It applies only to Entra External ID customer tenants (`tenantType = CIAM`).

#### Remediation action

Switch to the external tenant in the Microsoft Entra admin center. Under **Entra ID > Users > User
settings**, set **Restrict non-admin users from creating tenants** to **Yes**.

If the setting is not exposed in the external tenant's portal, an authorized administrator can update only
`defaultUserRolePermissions.allowedToCreateTenants` to `false` through the authorization policy API,
preserving all other settings. This pack does not perform updates.

#### Related links

- [Default user role permissions](https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions?view=graph-rest-1.0)
- [Update authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-update?view=graph-rest-1.0)

<!--- Results --->
%TestResult%
