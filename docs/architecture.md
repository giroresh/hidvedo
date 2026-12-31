# Architecture

This document is for administrators who want to understand HídVédő in detail, and for developers.

- [Components](#components)
- [What is stored where](#what-is-stored-where)
- [Encryption of stored keys](#encryption-of-stored-keys)
- [Folders in the secret management tool](#folders-in-the-secret-management-tool)
- [How a change is applied](#how-a-change-is-applied)
- [Taking over an existing interface](#taking-over-an-existing-interface)
- [Deletion and retention](#deletion-and-retention)
- [Database](#database)

![Overview of the components](architecture.svg)

## Components

| Component | Rights | Connections |
|---|---|---|
| **Server** | None on the host | Accepts HTTPS. Talks to the database, the agent, the secret management tool and the login service |
| **Agent** | Root rights limited by systemd to what WireGuard needs | None. It is reached only through a local socket |
| **Connection of a further server** | None | Connects from there to HídVédő and passes requests to the local agent |
| **Guest portal** | None, and no network access of its own | Accepts HTTPS through a port opened by systemd. Asks the server through a local socket |
| **Program for the terminal** | Those of its user | Uses the API like any other client |

The agent does not trust the server. It accepts only a fixed set of actions, checks every value itself and applies the limits set on its host. It never executes commands that it receives.

## What is stored where

| Data | WireGuard server | Database | Secret management tool |
|---|---|---|---|
| Running configuration (for example `wg0.conf`) | **Original** | Fingerprint only | – |
| Private key of an interface | **Original** | – | Copy, only on request ¹ |
| Public keys and addresses | **Original** | Copy | – |
| Names, owners, groups, end dates | – | **Original** | – |
| Networks, services, access, settings | – | **Original** | – |
| Profiles and private keys of devices | – | – | **Original** ¹ |
| Preshared keys | In use | – | **Original** ¹ |
| Activity log | Copy in the system log | **Original** | – |

¹ Without a secret management tool, encrypted in the database. If storing keys is switched off, they are not stored.

The WireGuard server is authoritative for what is running, the database for what it means. If the two differ, HídVédő shows the difference and an administrator decides.

The internet address of a device is shown while it is connected, but not stored with the device. HídVédő keeps only the time of the last contact, no history.

## Encryption of stored keys

Keys stored in the database are encrypted with the **master key**. It is kept in a file outside the data folder or, as a Transit key, in the secret management tool, which it never leaves. The encrypted data is bound to its device and public key: an older or foreign entry that somebody puts in its place cannot be opened.

Passwords are stored as hashes (Argon2id), and one-time links and their codes only as hashes.

## Folders in the secret management tool

```
<path>/<organisation>/users/<person>/<device>          profiles of devices that belong to a person
<path>/<organisation>/groups/<group>/<device>          profiles of devices that belong to a group
<path>/<organisation>/interfaces/<interface>           copies of interface keys
```

`<path>` is the dedicated path you specified. The other parts are IDs. The page shows the complete path of each profile.

Each profile has the fields `name`, `private_key`, `preshared_key`, `address`, `dns`, `endpoint`, `server_public_key`, `allowed_ips` and `profile`. The field `profile` contains the complete configuration for `wg-quick` and can be used without HídVédő.

**Direct access for users:** if people should read their own profiles in the secret management tool, set the **Area in the secret management tool** of each person to the ID used there, for example `identity.entity.id` in OpenBao. A single policy is then sufficient for everyone. Login names are not recommended, because they could be assigned to another person later.

## How a change is applied

1. The server checks the change, then the agent checks it again.
2. The agent compares the fingerprint of the configuration file. If somebody changed the file in the meantime, it stops.
3. It keeps the previous file, readable only for root. The last 10 versions are retained.
4. It writes the new file completely and then replaces the old one in one step.
5. It applies only the difference to the running interface with `wg set`. Other connections are not interrupted. Keys are passed through a pipe, never as an argument.
6. For connected networks, it also sets the routes.
7. It compares the result with the expected state. If they differ, it restores the previous state.
8. The server records the change in the activity log.

`wg syncconf` is deliberately not used: configurations often load their keys with a command, and `syncconf` would remove these keys from the running interface.

## Taking over an existing interface

The agent reads the file and the running state without changing anything. Names are suggested from the comments in the file, and unknown lines are kept. HídVédő points out:

- `SaveConfig = true`, because WireGuard would then overwrite the file itself. This line has to be removed before changes are possible.
- Commands such as `PostUp`. They are kept and cannot be changed in HídVédő.
- Differences between the file and the running state
- Keys that are loaded by a command instead of being in the file
- Devices with overlapping addresses

The private keys of existing devices are not on the server. These devices continue to work, but HídVédő can show a QR code only after they have received a new key.

## Deletion and retention

| What | Retention |
|---|---|
| Stored profile of a removed device | Deleted immediately, with all versions |
| Address of a removed device | Not assigned again for 30 days, because firewall rules for it may still exist |
| One-time links | Removed 30 days after they ended |
| Previous versions of the WireGuard configuration | The last 10 |
| Activity log | Unlimited. It retains the names and public keys of removed devices |

If the secret management tool is unavailable when a profile is to be deleted, HídVédő repeats the deletion later.

## Database

SQLite and PostgreSQL have the same tables. They are defined in [`internal/store/migrations`](../internal/store/migrations) and are adapted automatically when a new version starts.

- One installation serves one organisation (`tenant` in the tables). Every table contains its ID, and all references include it.
- IDs are random or time-ordered UUIDs, and times are in UTC.
- An address and a public key can exist only once per interface.
- Entries of the activity log are only added, never changed.
