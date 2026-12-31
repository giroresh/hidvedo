# Security

## Report a vulnerability

Please **do not open a public issue**. On GitHub, select **Security → Report a vulnerability** in this repository. Only the maintainers can read the report.

A report should contain:

- The version, shown at the bottom of the page **Status**
- What an attacker needs: no login, a login as a member, or a login as an administrator
- The steps to reproduce the problem, as short as possible

Please do not include real keys, profiles or addresses.

## Supported versions

Security fixes are provided for the latest version.

## Scope

In particular, the following must never be possible:

- Reading a private key, a preshared key or a stored profile without permission
- Obtaining root rights on a WireGuard server through the page, the server or the agent
- Connecting as the agent of a WireGuard server without its key or a valid code, or controlling an agent without being the HídVédő it belongs to
- Changing a device that is protected or outside the limits of the agent
- Logging in without the required second factor
- Access of a guest beyond the selected services, provided that the agent may set firewall rules

The properties of WireGuard listed under [Good to know](README.md#good-to-know) are not vulnerabilities of HídVédő.
