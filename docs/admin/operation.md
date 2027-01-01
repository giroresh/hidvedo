# Operation

- [Monitoring](#monitoring)
- [Backup](#backup)
- [Restore](#restore)
- [Update](#update)
- [Return to the previous version](#return-to-the-previous-version)
- [Troubleshooting](#troubleshooting)
- [Remove HídVédő](#remove-hídvédő)

The commands are run as root. For installations without a container, replace `podman exec hidvedo /hidvedo …` with `sudo -u hidvedo hidvedo …`. If you changed database settings, pass them to this command as well.

If HídVédő is unavailable, existing tunnels keep working. Only changes, end dates and the display in the page are affected.

## Monitoring

| What | How |
|---|---|
| State of all components | Page **Status**, or `GET /api/v1/status` with an API token (`interfaces:read`) |
| Is the server working? | `GET /api/v1/health` without login, or `podman exec hidvedo /hidvedo health` |
| Services | `systemctl status hidvedo hidvedo-agent.socket` |
| Messages | `journalctl -u hidvedo`, `journalctl -u hidvedo-agent` |

The agent is started by its socket when the server first needs it. Until then, the state "inactive" of `hidvedo-agent.service` is normal.

## Backup

| Data | Location | Backup |
|---|---|---|
| People, devices, settings, activity log | Database | With the command below |
| Master key, or the login for it in the secret management tool | `/var/lib/hidvedo-keys` | **Separately, never together with the database** |
| WireGuard configuration with the server key | `/etc/wireguard` | With your usual backup, encrypted |
| Settings of HídVédő | `/etc/hidvedo`, `*.d` folders of the services | With your usual backup, or your playbook |
| Profiles in the secret management tool | There | With the backup of this tool |

Create a backup of the database in one file. This works during operation, for SQLite and PostgreSQL alike:

```
umask 077
podman exec hidvedo /hidvedo backup > hidvedo.backup
```

Keys and other secrets in the file are encrypted. Names and addresses are not, so protect the file. The master key is not included.

## Restore

```
podman exec -i hidvedo /hidvedo restore < hidvedo.backup
systemctl restart hidvedo
```

The master key that belongs to the backup must be in `/var/lib/hidvedo-keys`. On a new computer, install HídVédő and copy this key there first.

The first command only checks whether the file is complete and the master key fits. The restart replaces **all** data and keeps the previous state as `/var/lib/hidvedo/before-restore-….backup`.

After a restore:

- All users have to log in again.
- **All API tokens are deleted.** Otherwise, a token that was withdrawn after the backup was made would be valid again. Create new tokens and enter them in your programs and in the terminal.
- One-time links that had not been opened are withdrawn. Create new ones if they are still needed.
- WireGuard itself is not changed. The page shows the differences, and you decide on each of them.
- Guests that are not in the backup remain blocked until you decide.
- **Check the list of users.** Accounts that were locked after the backup was made can log in again.
- The same applies if you use backup and restore to move from SQLite to PostgreSQL or back.
- Further WireGuard servers do not have to be connected again.

## Update

1. Create a [backup](#backup) and keep the present folder `build`.
2. Get the new version: `git pull`, then `deploy/download.sh`, or `deploy/build.sh` if you [build it yourself](installation.md#build-it-yourself).
3. Install it on all WireGuard servers, so that server and agents have the same version.

**With Ansible:** run your playbook again.

**Without Ansible,** in the folder `deploy`:

```
install -m 755 ../build/hidvedo-agent /usr/local/bin/
install -m 644 systemd/hidvedo-agent.{service,socket} /etc/systemd/system/
install -m 644 -t /etc/containers/systemd quadlet/hidvedo.{container,network}
podman pull $(sed -n 's/^Image=//p' quadlet/hidvedo.container)
systemctl daemon-reload
systemctl try-restart hidvedo-agent.service
systemctl restart hidvedo.service
```

Also replace the files of the permissions you granted and of the optional components you use, for example the guest portal. The database is adapted automatically at the first start. Tunnels are not interrupted.

## Return to the previous version

An older version does not open a database that was already adapted by a newer one. Therefore you need the backup made before the update:

1. Install the previous version from its folder `build`, with the files in `deploy` of that version (`git checkout` and its tag, see `git tag`).
2. Stop the server and set the current database aside. For SQLite, move the files `hidvedo.db*` out of `/var/lib/hidvedo`. For PostgreSQL, use a new, empty database.
3. Start the server and [restore](#restore) the backup.

Changes made after the backup are missing in HídVédő afterwards, but not in WireGuard. The page shows them as differences.

## Troubleshooting

| Problem | Cause and solution |
|---|---|
| The page does not open | `systemctl status hidvedo` and `journalctl -u hidvedo` show the reason. By default, the page is [available only on the server itself](configuration.md#access-to-the-page) |
| The server does not start after a restart of the computer | If the master key is in the secret management tool, the tool has to be available and unsealed |
| "The agent on the WireGuard host doesn't answer" | Check `systemctl status hidvedo-agent.socket` and `journalctl -u hidvedo-agent`. An invalid value in `/etc/hidvedo/agent.env` prevents the start |
| An action is not permitted | The agent lacks a [permission](configuration.md#permissions-of-the-agent), or the device is outside its [limits](configuration.md#limits-of-the-agent) |
| The login service or the secret management tool cannot be reached | If it runs on the same host, see [Network of the container](configuration.md#network-of-the-container) |
| A passkey cannot be registered | Passkeys need HTTPS, a DNS name and `HIDVEDO_PUBLIC_URL` |
| A device connects but reaches nothing | Check the forwarding (`net.ipv4.ip_forward=1`) and your firewall. The page of the interface shows the required rules |
| A device does not connect | See [Administration](administration.md#if-a-device-does-not-connect) |
| The setup code is unknown | `podman exec hidvedo /hidvedo setup-code`. This works until the first administrator exists |
| Someone lost all second factors | Another administrator resets them under **Users** |

If you report a problem, include the version from the page **Status**, but no keys, profiles or addresses.

## Remove HídVédő

Your tunnels continue to work, because WireGuard uses its own configuration.

**With Ansible:** set `hidvedo_state: absent`. The data is kept unless you also set `hidvedo_remove_data: true`.

**Without Ansible:**

```
for unit in hidvedo-agent.socket hidvedo-portal.socket hidvedo-agent-link hidvedo-agent-guests; do
  systemctl disable --now $unit
done
systemctl disable hidvedo          # only without a container
systemctl stop hidvedo hidvedo-agent hidvedo-portal
nft delete table inet hidvedo
rm -r /etc/systemd/system/hidvedo* /etc/containers/systemd/hidvedo* /usr/local/bin/hidvedo* /etc/hidvedo
rm /etc/sysusers.d/hidvedo.conf /etc/tmpfiles.d/hidvedo.conf
systemctl daemon-reload
podman network rm hidvedo
```

Messages about components that are not installed can be ignored. If `hidvedo-agent-start@….path` was enabled for an interface, disable it first.

> [!WARNING]
> Without the firewall rules of HídVédő, guests and connected networks are no longer restricted. Remove their devices first, or replace the rules with your own.

The following folders remain. Delete them only if you no longer need their content:

| Folder | Content |
|---|---|
| `/var/lib/hidvedo` | Database and created certificate |
| `/var/lib/hidvedo-keys` | Master key, or the login for it |
| `/var/lib/hidvedo-link` | Key for the connection of a further WireGuard server |
| `/var/lib/hidvedo-agent` | Previous versions of the WireGuard configuration, including private keys |
