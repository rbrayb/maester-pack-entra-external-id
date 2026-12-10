# Changelog

Every release of the pack, newest first. Install-MtPack shows the version; Update-MtPack moves to a newer one.

## Unreleased

- Corrected custom OIDC provider detection and changed unlinked providers to an Investigate result, since they may be used for invitation redemption.
- Corrected Graph collection handling and user-flow application link discovery for checks 1005, 1006 and 2003-2005.
- Measure pending guest invitations from the latest state change and report missing timestamps for review.

## 0.1.1

- Added nine checks for user flows, linked applications, guest invitations, inactive federated guests and guest administrators, and unknown display names.
- Corrected the author metadata for the Entra External ID tests.

## 0.1.0

- Initialized the Entra External ID Security pack from the Maester demo pack.
- Included demo checks as examples; these are not yet Entra External ID security checks.
