# Ansible role

The role `hidvedo` installs the server, the agent and optionally the guest portal on a WireGuard server. It is idempotent: a second run changes nothing.

It does not change your WireGuard configuration, running tunnels, firewall, proxy or DNS. Unless you grant further permissions, the agent can only read.

## Use

```
deploy/download.sh          # for arm64: deploy/download.sh arm64
ansible-playbook -i my-server, -K --check --diff deploy/ansible/example.yml    # preview
ansible-playbook -i my-server, -K deploy/ansible/example.yml                   # install
```

The script fetches the programs of this version into the folder `build`, and the target fetches the image from `ghcr.io`. If you [built both yourself](../../docs/admin/installation.md#build-it-yourself), also set `hidvedo_image_archive`.

[`example.yml`](example.yml) is a template for your own playbook. Show the code for the [first login](../../docs/admin/installation.md#first-login) with `ssh my-server sudo podman exec hidvedo /hidvedo setup-code`.

Requirements: Ansible 2.15 or newer. The target needs systemd and, for the operation in containers, Podman 5 or newer.

## Common settings

**Permissions and limits of the agent,** see [Configuration](../../docs/admin/configuration.md#permissions-of-the-agent)

| Purpose | Setting |
|---|---|
| Manage devices in the page | `hidvedo_agent_change: true`, preferably with `hidvedo_agent_range` |
| Protect individual devices from changes | `hidvedo_agent_protected` with their public keys |
| Enforce access with the firewall | `hidvedo_agent_guests: true` |
| Search for the reason of connection problems | `hidvedo_agent_search: true` |
| Connect other networks | `hidvedo_agent_networks: [192.168.50.0/24]`, preferably with `hidvedo_agent_guests: true` |
| Create interfaces | `hidvedo_agent_create: [wg1]` |
| Change port, range and key of an interface | `hidvedo_agent_interface: true`, not together with a range or protected devices |
| Store a copy of the server key | `hidvedo_agent_key_copy: true` |

**Server**

| Purpose | Setting |
|---|---|
| Own certificate | `hidvedo_tls: files`, `hidvedo_tls_cert`, `hidvedo_tls_key` |
| Reverse proxy with HTTPS on the same computer | `hidvedo_tls: none`, `hidvedo_public_url`, `hidvedo_trusted_proxies` |
| PostgreSQL | `hidvedo_database_url`, `hidvedo_database_password` |
| OpenID Connect | `hidvedo_oidc_*` |
| LDAP | `hidvedo_ldap_*` |
| Guest portal for one-time links | `hidvedo_portal: true`, `hidvedo_portal_url`, and a certificate in `/etc/hidvedo/portal-tls` |
| Operation without containers | `hidvedo_mode: service`, `hidvedo_server_binary` |

**Further WireGuard servers**

| Where | Setting |
|---|---|
| Server with HídVédő | `hidvedo_agents_listen`, `hidvedo_agents_address` |
| Each further server | `hidvedo_mode: agent`, `hidvedo_join_address`, and for the first run `hidvedo_join_code` |

**Removal:** `hidvedo_state: absent`. The data is kept unless `hidvedo_remove_data: true` is set.

Store passwords and other secrets in Ansible Vault or your secret management tool, not in the playbook.

## All settings

```
ansible-doc -t role -r deploy/ansible/roles hidvedo
```
