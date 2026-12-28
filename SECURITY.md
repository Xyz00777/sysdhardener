# Security reporting

Use **Security → Report a vulnerability** on the
[project security page](https://github.com/Xyz00777/sysdhardener/security)
when private reporting is available. If it is disabled, open a public issue
requesting a private contact channel **without disclosing the issue**. Do
not attach production traces, credentials, raw unit files or customer data.

Include the affected release and hash, architecture, kernel and systemd
versions, observation mode, required privileges, expected behavior, impact
and a minimal synthetic reproduction. Report suspected release substitution
with asset names and verification output; do not run the suspect binary.

Fixes target the latest published release line. Older pre-1.0 builds have
no guaranteed backports. An unpublished branch or tag is not a security
update. Check [release provenance](RELEASING.md#verify-a-download) before
using a binary, particularly before privileged observation.
