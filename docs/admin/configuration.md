# Configuration

- [Where settings belong](#where-settings-belong)
- [Permissions of the agent](#permissions-of-the-agent)
- [Limits of the agent](#limits-of-the-agent)
- [Create interfaces](#create-interfaces)
- [Connect other networks](#connect-other-networks)
- [Access to the page](#access-to-the-page)
- [Certificate](#certificate)
- [Secret management tool](#secret-management-tool)
- [PostgreSQL](#postgresql)
- [Login service or LDAP](#login-service-or-ldap)
- [Guest portal](#guest-portal)
- [Further WireGuard servers](#further-wireguard-servers)
- [All settings of the server](#all-settings-of-the-server)

## Where settings belong

With Ansible, set all values in your playbook, see [Ansible role](../../deploy/ansible/README.md). This chapter describes the settings themselves and how to make them without Ansible.

Do not edit the delivered files, because an update replaces them. Create additional files instead:

| Component | File | Section |
|---|---|---|
| Server, container | `/etc/containers/systemd/hidvedo.container.d/local.conf` | `[Container]` |
| Server, without container | `/etc/systemd/system/hidvedo.service.d/local.conf` | `[Service]` |
| Guest portal, container | `/etc/containers/systemd/hidvedo-portal.container.d/local.conf` | `[Container]` |
| Agent, names and limits | `/etc/hidvedo/agent.env` | – |

The examples below are for containers. Apply changes to the server with:

```
systemctl daemon-reload
systemctl restart hidvedo
```

Commands with file names such as `systemd/…` are run as root in the folder `deploy`.

## Permissions of the agent

After the installation, the agent can only read. Each permission is a separate file in `systemd/agent-permissions/`:

| File | Permission | Without it |
|---|---|---|
| `change.conf` | Add, change and remove devices | The page shows the lines for the configuration, and you enter them yourself |
| `guests.conf` | Enforce the selected access with firewall rules (nftables) | The access of guests, networks and other devices is not enforced |
| `logs.conf` | Read the messages of WireGuard. This includes read access to the entire system log | The page shows only likely causes of a problem |
| `debug.conf` | Switch on detailed messages of WireGuard for up to 10 minutes. Also requires `logs.conf` | Most causes cannot be determined, because WireGuard normally logs almost nothing |
| `interface.conf` | Change port, address range and key of an interface. Not possible while [limits](#limits-of-the-agent) are set | You change them in the configuration file |
| `create.conf` | [Create interfaces](#create-interfaces) with the names you specify | You create interfaces yourself and take them over |
| `key-copy.conf` | Copy the private key of an interface to the storage for profiles. If the server program were compromised, this key could be obtained | Back up the key yourself. If it is lost, all devices need a new profile |

Grant a permission:

```
install -D -m 644 systemd/agent-permissions/change.conf /etc/systemd/system/hidvedo-agent.service.d/change.conf
systemctl daemon-reload
systemctl try-restart hidvedo-agent.service
```

For `guests.conf`, also install the service that restores the rules when the computer starts:

```
install -m 644 systemd/hidvedo-agent-guests.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hidvedo-agent-guests.service
```

To withdraw a permission, delete its file and run the last two commands of the first example again. For `guests.conf`, also remove the service and the rules that are already in force:

```
systemctl disable --now hidvedo-agent-guests.service
rm /etc/systemd/system/hidvedo-agent-guests.service /var/lib/hidvedo-agent/guests.json
nft delete table inet hidvedo
```

After that, guests and connected networks are no longer restricted.

**Commands in the configuration file** (`PreUp`, `PostUp`, `PreDown`, `PostDown`) run as root. HídVédő shows them but never changes them, regardless of its permissions.

## Limits of the agent

Limits are recommended together with `change.conf`. They are set in `/etc/hidvedo/agent.env`:

```
HIDVEDO_AGENT_INTERFACES=wg0
HIDVEDO_AGENT_RANGE=10.0.0.128/25
HIDVEDO_AGENT_PROTECTED=
HIDVEDO_AGENT_NETWORKS=192.168.50.0/24
```

| Setting | Meaning | If not set |
|---|---|---|
| `HIDVEDO_AGENT_INTERFACES` | Interfaces the agent may see | – |
| `HIDVEDO_AGENT_RANGE` | Only devices whose addresses are all in these ranges can be changed. If the tunnel also uses IPv6, specify a range for it too | All addresses |
| `HIDVEDO_AGENT_PROTECTED` | Public keys of devices that can never be changed. The page shows their names | None |
| `HIDVEDO_AGENT_NETWORKS` | Private networks that may be [connected](#connect-other-networks) | None |
| `HIDVEDO_AGENT_CREATE` | Names of interfaces that may be [created](#create-interfaces) | None |

**Public addresses in the tunnel:** in the page, an interface can only get private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7` for IPv6). Otherwise, a compromised server program could direct traffic for addresses on the internet into the tunnel. If your devices use public addresses, for example global IPv6 addresses, there are two ways:

- For an interface that is created in the page, name the public range in `HIDVEDO_AGENT_RANGE`, **together with the private ranges** that are in use: `HIDVEDO_AGENT_RANGE=10.1.0.0/24,2001:db8:1:2::/64`.
- For an existing interface, enter the range in its configuration file. Ranges that are already there can always stay.

Several values are separated by commas. Apply the changes with `systemctl try-restart hidvedo-agent.service`. With an invalid value, the agent does not start, and `journalctl -u hidvedo-agent` shows the reason.

## Create interfaces

Specify the permitted names in `/etc/hidvedo/agent.env`, for example `HIDVEDO_AGENT_CREATE=wg1`. If `HIDVEDO_AGENT_RANGE` is set, it must include the range of the new interface. Without it, only private ranges are possible. Then run the following commands, and `systemctl enable` once for each name:

```
install -m 644 systemd/hidvedo-agent-start@.{path,service} /etc/systemd/system/
install -D -m 644 systemd/agent-permissions/create.conf /etc/systemd/system/hidvedo-agent.service.d/create.conf
systemctl daemon-reload
systemctl enable --now hidvedo-agent-start@wg1.path
systemctl try-restart hidvedo-agent.service
```

The interface can now be created in the page. The agent writes the configuration file, and systemd starts the interface as `wg-quick@wg1`, also after a restart of the computer.

## Connect other networks

1. Permit the network with `HIDVEDO_AGENT_NETWORKS`. The agent then sets the route on this server.
2. Grant `guests.conf`, so that the firewall enforces what the other network may reach.
3. Allow forwarding on both sides: `net.ipv4.ip_forward=1`, and for IPv6 `net.ipv6.conf.all.forwarding=1`. HídVédő does not change these settings and does not open your firewall.

The remaining steps are described in [Administration](administration.md#connect-another-network).

## Access to the page

By default, the page is available only on the server itself. To make it available in your internal network or through the tunnel, specify an internal address:

```
[Container]
# The empty line removes the default value.
PublishPort=
PublishPort=10.0.0.1:8733:8733
Environment=HIDVEDO_PUBLIC_URL=https://vpn.example.com:8733
Environment=HIDVEDO_NAMES=vpn.example.com
```

- Do not use a public address. The page is not intended for access from the internet.
- `HIDVEDO_PUBLIC_URL` is the address as entered in the browser. Passkeys and login services require it.
- `HIDVEDO_NAMES` adds names to the certificate created by HídVédő.
- Without a container, use `Environment=HIDVEDO_LISTEN=10.0.0.1:8733` instead of `PublishPort`.

### Reverse proxy

If a reverse proxy on the same computer handles HTTPS:

```
[Container]
Environment=HIDVEDO_TLS=none
Environment=HIDVEDO_PUBLIC_URL=https://vpn.example.com
Environment=HIDVEDO_TRUSTED_PROXIES=10.89.73.1
```

The proxy forwards requests to `http://127.0.0.1:8733` and has to send the header `X-Forwarded-For`. `10.89.73.1` is the address from which the container sees the host. Without a container, it is `127.0.0.1`. This setting ensures that the activity log contains the addresses of the actual visitors. The proxy must also accept only internal connections.

### Network of the container

The container has its own network, so that other containers cannot access the page directly.

- If your firewall blocks new networks, the server cannot reach services **on the same host**, for example a login service. The following nftables rules allow it:
  ```
  iifname "hidvedo0" tcp dport 443 accept
  iifname "hidvedo0" udp dport 53 accept
  ```
- `127.0.0.1` in a container is the container itself. Services on the same host, for example OpenBao, must therefore listen on another address.
- If `10.89.73.0/24` is already in use, select another range in an additional file `/etc/containers/systemd/hidvedo.network.d/local.conf`, and adjust `HIDVEDO_TRUSTED_PROXIES`.

## Certificate

| `HIDVEDO_TLS` | Use |
|---|---|
| `generated` (default) | HídVédő creates its own certificate. Browsers show a warning until the certificate is trusted |
| `files` | Your own certificate |
| `none` | A reverse proxy handles HTTPS |

HídVédő does not obtain certificates itself. Use your certificate authority or a tool such as certbot.

**Own certificate:**

```
[Container]
Volume=/etc/hidvedo/tls:/etc/hidvedo/tls:ro
Environment=HIDVEDO_TLS=files
Environment=HIDVEDO_TLS_CERT=/etc/hidvedo/tls/tls.crt
Environment=HIDVEDO_TLS_KEY=/etc/hidvedo/tls/tls.key
```

Always mount the folder instead of the single files, otherwise a renewed certificate is not visible in the container. The files must be readable for the group `hidvedo`:

```
install -d -m 750 -g hidvedo /etc/hidvedo/tls
```

A renewed certificate is used within a minute, without a restart.

**Example for certbot:** because the page is not available from the internet, use a DNS challenge. An executable file in `/etc/letsencrypt/renewal-hooks/deploy/` passes on each renewal. Run it once by hand for the existing certificate.

```
#!/bin/sh
set -e
live=/etc/letsencrypt/live/vpn.example.com
[ "${RENEWED_LINEAGE:-$live}" = "$live" ] || exit 0
install -m 640 -g hidvedo "$live/privkey.pem" /etc/hidvedo/tls/tls.key
install -m 640 -g hidvedo "$live/fullchain.pem" /etc/hidvedo/tls/tls.crt
```

## Secret management tool

HídVédő supports OpenBao and HashiCorp Vault. Enter the address and the login in the page under **Settings**. The installation and operation of the tool are not part of HídVédő. The following is required:

| Requirement | For | Purpose |
|---|---|---|
| Create, read, update | One dedicated path in a KV store, version 2 | Store and show profiles |
| List, read and delete metadata | The same path | Delete a profile with all its versions |
| Login with AppRole | – | Access without a person |
| Encrypt and decrypt | One Transit key of the type `aes256-gcm96`, without permission to export, change or delete it | Only if the master key is also kept there |

Example of a policy for the path `secret/hidvedo` and the key `hidvedo`:

```
path "secret/data/hidvedo/*"     { capabilities = ["create", "read", "update"] }
path "secret/metadata/hidvedo/*" { capabilities = ["list", "read", "delete"] }
path "transit/encrypt/hidvedo"   { capabilities = ["update"] }
path "transit/decrypt/hidvedo"   { capabilities = ["update"] }
```

Do not grant further rights. HídVédő checks this and warns if the login can access more than its own path. The structure of the path is described in [Architecture](../architecture.md#folders-in-the-secret-management-tool).

> [!NOTE]
> If the tool runs on the same computer as HídVédő and unseals itself automatically, a copy of the entire disk contains everything needed to read the profiles. A separate computer or unsealing by hand prevents this.

## PostgreSQL

SQLite is built in and sufficient for most installations. To use PostgreSQL, create a user and an empty database owned by this user:

```
[Container]
Volume=/etc/hidvedo/database-password:/etc/hidvedo/database-password:ro
Environment=HIDVEDO_DATABASE_URL=postgres://hidvedo@db.example.com/hidvedo?sslmode=verify-full
Environment=HIDVEDO_DATABASE_PASSWORD_FILE=/etc/hidvedo/database-password
```

The tables are created automatically. **Existing data is moved from SQLite at the first start**, and the previous file is renamed to `hidvedo.db.moved`. If this fails, the server does not start, and the previous file remains unchanged. Create a [backup](operation.md#backup) first.

## Login service or LDAP

| | OpenID Connect | LDAP |
|---|---|---|
| Suitable for | Organisations with a login service, for example Authelia or Keycloak | Organisations without one |
| Password | Entered only at the login service | Entered in HídVédő |
| Second factor | Handled by the login service | Handled by HídVédő |

Use only one of them, otherwise the same person has two accounts. Local accounts continue to work, so that you can log in if the service is unavailable.

Configure them in the page under **Settings**, or on the server with the settings `HIDVEDO_OIDC_*` or `HIDVEDO_LDAP_*` [below](#all-settings-of-the-server). Settings on the server take precedence and cannot be changed in the page.

- Redirect address for the login service: `<HIDVEDO_PUBLIC_URL>/api/v1/auth/oidc/main/callback`
- **Specify a group of permitted users.** Otherwise everyone in the login service or directory can log in as a member.
- **Check and connect** tries the client secret at the login service before it is stored.
- Nested groups are not evaluated.

## Guest portal

The guest portal lets people outside your network open one-time links. It does not offer anything else, and the page itself remains internal.

1. Store a certificate trusted by browsers in `/etc/hidvedo/portal-tls` as `tls.crt` and `tls.key`, readable for the group `hidvedo-portal`. The portal does not work without encryption. For certbot, adapt the example [above](#certificate). Renewed files are detected automatically.
2. Specify the address of the portal in the settings of the server:
   ```
   [Container]
   Environment=HIDVEDO_PORTAL_URL=https://link.example.com:8443
   ```
3. Install and start the portal:
   ```
   podman pull ghcr.io/giroresh/hidvedo-portal:0.0.2
   install -m 644 systemd/hidvedo-portal.socket /etc/systemd/system/
   install -m 644 quadlet/hidvedo-portal.container /etc/containers/systemd/
   systemctl daemon-reload
   systemctl enable --now hidvedo-portal.socket
   systemctl restart hidvedo
   ```
4. Open TCP port 8443 in your firewall.

Without a container, install `../build/hidvedo-portal` in `/usr/local/bin/` and use `systemd/hidvedo-portal.service` instead of the container file.

Behind a proxy, set `HIDVEDO_PORTAL_TRUSTED_PROXIES` to the address of the proxy, so that failed attempts are counted for the actual visitor.

## Further WireGuard servers

Only the agent is installed on each further server. **It connects to HídVédő**, so that no port has to be opened there for the management, and the server can be behind a router. Both sides identify each other by their own keys.

**On the server with HídVédő**, permit the connections:

```
[Container]
PublishPort=0.0.0.0:8734:8734
Environment=HIDVEDO_AGENTS_LISTEN=0.0.0.0:8734
Environment=HIDVEDO_AGENTS_ADDRESS=vpn.example.com:8734
```

`HIDVEDO_AGENTS_ADDRESS` is the address the other servers use. Open the port in your firewall, preferably only for these servers. A proxy may forward the connection but must not decrypt it.

**On the further server:**

1. Install [users, folders and the agent](installation.md#install-step-by-step) (steps 1 and 2), and grant the required permissions.
2. Install the connection:
   ```
   install -m 644 systemd/hidvedo-agent-link.service /etc/systemd/system/
   systemctl daemon-reload
   ```
3. In the page, select **Agent → Connect another server**. It creates a code that is valid once and for one hour, and shows the remaining commands.

Please note:

- What HídVédő may do there is decided on that server, with the same permissions and limits. This also applies if HídVédő itself were compromised.
- `systemctl disable --now hidvedo-agent-link` on the further server ends the connection at any time.
- Without the connection, all tunnels continue to work. Changes and end dates for that server take effect when it is connected again.
- Each network and each service belongs to one server. Two servers can therefore use the same address range.

## All settings of the server

| Name | Meaning | Default |
|---|---|---|
| `HIDVEDO_LISTEN` | Address and port of the page | `127.0.0.1:8733` |
| `HIDVEDO_PUBLIC_URL` | Address of the page in the browser. Required for passkeys and OpenID Connect | – |
| `HIDVEDO_TLS` | `generated`, `files` or `none` | `generated` |
| `HIDVEDO_TLS_CERT`, `HIDVEDO_TLS_KEY` | Paths of the certificate and its key, with `files` | – |
| `HIDVEDO_NAMES` | Additional names for the created certificate, separated by spaces | – |
| `HIDVEDO_TRUSTED_PROXIES` | Addresses of your proxies | None |
| `HIDVEDO_DATA_DIR` | Folder for the database and the created certificate | `/var/lib/hidvedo` |
| `HIDVEDO_KEY_DIR` | Folder for the master key. Must be a different folder | `/var/lib/hidvedo-keys` |
| `HIDVEDO_DATABASE_URL` | PostgreSQL, without the password. For a socket: `postgres://hidvedo@/hidvedo?host=/run/postgresql` | SQLite |
| `HIDVEDO_DATABASE_PASSWORD_FILE` | File with the password | – |
| `HIDVEDO_PORTAL_URL` | Address of the guest portal | Links lead to the page |
| `HIDVEDO_AGENTS_LISTEN`, `HIDVEDO_AGENTS_ADDRESS` | Connections of further WireGuard servers | Off |
| `HIDVEDO_AGENT_SOCKET` | Socket of the local agent | `/run/hidvedo-agent/agent.sock` |
| `HIDVEDO_OIDC_ISSUER`, `HIDVEDO_OIDC_CLIENT_ID` | Login service and client ID | Off |
| `HIDVEDO_OIDC_CLIENT_SECRET_FILE` | File with the client secret | – |
| `HIDVEDO_OIDC_NAME` | Text on the login button | `Single sign-on` |
| `HIDVEDO_OIDC_GROUPS_CLAIM` | Field that contains the groups | `groups` |
| `HIDVEDO_OIDC_ADMIN_GROUP` | Members of this group are administrators | None |
| `HIDVEDO_OIDC_USER_GROUP` | Only members of this group may log in | **Everyone** |
| `HIDVEDO_LDAP_ADDRESS` | LDAP server, for example `ldaps://ldap.example.com` | Off |
| `HIDVEDO_LDAP_START_TLS` | `yes` for `ldap://` with StartTLS | – |
| `HIDVEDO_LDAP_BIND_DN`, `HIDVEDO_LDAP_PASSWORD_FILE` | Account for searching, and the file with its password | – |
| `HIDVEDO_LDAP_BASE_DN` | Location of the people | – |
| `HIDVEDO_LDAP_LOGIN_ATTRIBUTE` | Attribute with the login name. For Active Directory: `sAMAccountName` | `uid` |
| `HIDVEDO_LDAP_GROUP_BASE_DN` | Location of the groups, only if people do not have the attribute `memberOf` | – |
| `HIDVEDO_LDAP_ADMIN_GROUP` | Members of this group are administrators | None |
| `HIDVEDO_LDAP_USER_GROUP` | Only members of this group may log in | **Everyone** |
| `HIDVEDO_LDAP_CA_FILE` | Own certificate authority of the LDAP server | Those of the system |

Files with passwords must be readable only for the user `hidvedo`. In a container, they also have to be mounted with `Volume=`. For LDAP groups, specify the full DN if other people can create groups in your directory.
