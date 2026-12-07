Checks that `defaultUserRolePermissions.allowedToCreateApps` is `false` in the external tenant's
authorization policy. Application registration should be reserved for authorized administrators or
application developers rather than granted through the default user role.

This is a tenant-wide authorization check, not a check of customer sign-up or application consent.
It applies only to Entra External ID customer tenants (`tenantType = CIAM`).

#### Remediation action

In the Microsoft Entra admin center, switch to the external tenant. Under **Entra ID > Users > User
settings**, set **Users can register applications** to **No**. Assign an appropriate role, such as
Application Developer, only to users who need to register applications.

Alternatively, an authorized administrator can update only
`defaultUserRolePermissions.allowedToCreateApps` to `false` through the authorization policy API,
preserving all other settings. This pack does not perform updates.

#### Related links

- [Default user role permissions](https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions?view=graph-rest-1.0)
- [Update authorization policy](https://learn.microsoft.com/graph/api/authorizationpolicy-update?view=graph-rest-1.0)

<!--- Results --->
%TestResult%
