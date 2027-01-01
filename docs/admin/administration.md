# Administration

This chapter describes the work of an administrator in the web page. For settings on the server, see [Configuration](configuration.md). What users do themselves is described in the [User guide](../user-guide.md).

- [First steps](#first-steps)
- [Connect a device](#connect-a-device)
- [Hand over a profile](#hand-over-a-profile)
- [Manage devices](#manage-devices)
- [If a device does not connect](#if-a-device-does-not-connect)
- [Networks and services](#networks-and-services)
- [Connect another network](#connect-another-network)
- [Users, groups and API tokens](#users-groups-and-api-tokens)
- [WireGuard servers and interfaces](#wireguard-servers-and-interfaces)
- [Settings, status and activity log](#settings-status-and-activity-log)

## First steps

After the first login, the page lists what is still to be done:

1. **Decide where profiles are stored** (Settings):

   | Choice | Suitable if | Please note |
   |---|---|---|
   | Secret management tool (recommended) | You use OpenBao or HashiCorp Vault | HídVédő needs [one path of its own](configuration.md#secret-management-tool) |
   | Encrypted in the database | You have no such tool | Back up the master key separately. Without it, stored profiles are lost |
   | Not stored | Keys must not be kept anywhere | Each profile is shown once. If it is lost, the device needs a new key |

2. **Take over your WireGuard interface.** HídVédő shows the devices it found and suggests names for them. The configuration stays as it is, and no connection is interrupted. If you do not have an interface yet, HídVédő can [create one](configuration.md#create-interfaces).
3. **Connect the first device.**

### Roles

| | Administrator | Member |
|---|---|---|
| See devices | All | Their own and those of their groups |
| Show profile and QR code | Yes, recorded in the activity log | Yes, for these devices |
| Pause and resume | Yes | Yes, but not if an administrator paused the device |
| Add, change and remove devices | Yes | No |
| Users, networks, services, settings | Yes | No |

## Connect a device

Select **Peers → Connect a device**. A peer is a device with a tunnel to your server.

**1. What**

![Types of devices in the wizard](../pictures/wizard-kind.png)

Choose the type and enter a name and the owner, which is a person or a group.

| Type | Intended for |
|---|---|
| Phone | Import by QR code |
| Computer | Import by file |
| Server | Can fetch its profile from the secret management tool |
| Guest | Access ends after 7 days unless you choose another date. The firewall limits it to the selected access |
| Another network | An office, a data centre or a cloud, see [Connect another network](#connect-another-network) |

An end date is possible for every type.

**2. Access**

- **Only selected services:** choose from the list or add a new service.
- **Everything:** all networks in your list. Internet traffic does not go through the tunnel.

With **The firewall enforces this**, the device reaches only what you selected, even if its user edits the profile. This is always active for guests and other networks. It requires a [permission of the agent](configuration.md#permissions-of-the-agent).

**3. Key**

- **We do:** HídVédő creates the key and stores the profile. You can show it again at any time.
- **The device itself:** enter only the public key of the device. The private key never leaves it. If you wish, you can store a copy of the private key as a backup.

If storing keys is switched off, your browser creates the key instead, and the profile is shown only once.

**4. Connect**

Scan the QR code with the WireGuard app or import the file. The page shows **Connected** as soon as the device has reported. You do not have to wait: the device remains in the list.

If you are using the page on the phone you want to connect, select **I'm on this phone right now** to get the file instead of the QR code.

## Hand over a profile

| Way | Suitable for |
|---|---|
| The owner logs in and opens the device | People with an account |
| Secret management tool | Servers and people with access to it. The page shows the complete path |
| One-time link | Guests and people without an account |

**One-time link:** open the device and select **Make a link**. The link is valid for 1, 3 or 7 days, works once and requires a code. Send the link and the code in two different ways, for example by mail and by phone. After five wrong codes, the link is blocked.

If the link was used by the wrong person, give the device a new key. The previous key stops working immediately.

People outside your network can open links only if the [guest portal](configuration.md#guest-portal) is installed.

## Manage devices

Select a device in the list to see its details.

| Action | Effect |
|---|---|
| **Pause** | The device is disconnected immediately, for example if it was lost. The app on the device continues to show "on" |
| **Resume** | The device is allowed again. It can take up to two minutes until it reconnects by itself |
| **Change** | Name, owner, end date and access |
| **New key** | For a lost device or a profile in the wrong hands. The previous key stops working immediately, and the device needs its new profile |
| **Remove** | Removes the device from WireGuard and deletes its stored profile |

Opening a profile with its keys is recorded in the activity log. If the last handover was some time ago, HídVédő asks you to log in again first.

### Needs a new profile

WireGuard apps do not receive settings from the server. If something changes that a device has to know, it needs its new profile: for example a new key or address of the server, or other networks. HídVédő marks these devices and gives the reason. A new key is recognised as soon as the device connects. Other changes are confirmed with **The device has the new profile**.

## If a device does not connect

If nothing arrives, the wizard shows the likely causes:

- The tunnel is not switched on in the app.
- The profile on the device is not the current one. Import it again.
- The UDP port of the server is blocked by a firewall or not forwarded by a router.
- The address of the server is wrong or cannot be reached from the location of the device.
- The network of the device blocks UDP. Try mobile data.
- The device has not sent anything yet. WireGuard stays silent until a program uses the tunnel.

**Look for the reason on the server:** HídVédő can also read the messages of WireGuard. WireGuard normally logs almost nothing, so detailed messages are switched on for up to 5 minutes. Before that, the page explains what happens and asks for your consent. The messages concern all WireGuard connections of this server, and IP addresses of devices then appear in its system log. This requires two [permissions of the agent](configuration.md#permissions-of-the-agent).

## Networks and services

A **network** is an address range, for example the office network `10.10.0.0/24`. Devices with access to "Everything" receive a route to all networks.

A **service** is a single program, for example a wiki at `10.0.0.5`, TCP port 443. Add services if devices should reach only certain programs. The address has to be in one of your networks.

If several WireGuard servers are managed, each network and each service belongs to one of them.

## Connect another network

A device on the other side becomes the way to its entire network.

1. Choose the type **Another network** and enter the networks there, for example `192.168.50.0/24`. Only private networks are possible, and they must not overlap with yours.
2. Select what the other network may reach. By default, both sides can start connections. With **Devices there may not start connections to us**, only your side can.
3. Install the profile on the device there, usually a router or a server. The page lists the remaining steps: forwarding of traffic and a static route.

The WireGuard server must [allow the network](configuration.md#connect-other-networks) first. The new network then appears in your list of networks, so that you can give other devices access to it.

## Users, groups and API tokens

**Users** receive a start code from you, valid once and for 7 days. With it they set their password, and then their second factor. If you use a login service or LDAP, accounts are created at the first login.

- **Lock** ends the session and pauses all devices of the person.
- **New start code** helps if a person with a local account has lost the password or all second factors. They set both again.
- **Reset second factor** does the same for accounts from LDAP. The person registers a new one at the next login.
- **Remove** asks whether the devices are removed or given to someone else.

**Have at least two administrators** with a local account and two second factors each. An administrator who has lost all second factors can only be helped by another administrator.

**Groups** are for shared devices, for example those of a team. All members see the devices of the group.

**API tokens** (Users → Programs) are for other programs and for the [terminal](../terminal.md). Choose only the permissions that are needed. A token is valid for one year at most and is shown once.

Some actions open a way to existing profiles. For these, a token also needs the permission to read profiles (`profiles:read`): creating a one-time link, giving a device to another owner, and adding members to a group.

## WireGuard servers and interfaces

The page **Agent** shows each WireGuard server, the permissions of its agent and the devices that are protected from changes.

On the page of an interface you can change its address for devices and its DNS servers and, with the respective permission, its port, address range and key. Before saving, HídVédő shows how many devices need a new profile.

It also shows the firewall rules the server needs, as text. HídVédő does not open ports in your firewall.

**Changes made outside HídVédő** are shown in the list of peers. For each difference you decide whether to take it over or to restore the previous state. If you do not know who made a change, find out first: an unknown device could be an intruder.

**Stop managing** ends the administration of an interface. The tunnel and its file remain unchanged. The profiles stored for its devices are deleted.

To connect an additional WireGuard server, see [Further WireGuard servers](configuration.md#further-wireguard-servers).

## Settings, status and activity log

| Page | Content |
|---|---|
| **Settings** | Storage of profiles and master key, login service, LDAP, name, logo and colour |
| **Status** | State of the database, secret management tool, agents, certificate and login service, and the version |
| **Activity log** | Who did what and when. Entries cannot be changed or deleted in HídVédő |
| **Your name**, top right | Password (only for local accounts), second factors, language. Register two second factors, so that you can still log in if one is lost |
| **API docs** | Description of the API, to try out directly |
