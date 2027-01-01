<img src="assets/logo.svg" alt="" width="208">

# HídVédő

*Hungarian for "bridge guard".*

**HídVédő is a management tool for WireGuard. It gives every person and every device the right access, without sending keys by mail or chat.**

It works with the WireGuard server you already run and with the standard WireGuard apps. A wizard creates the profile, your secret management tool keeps it safe, and the page shows as soon as the device is connected.

![List of peers with their connection state](docs/pictures/devices.png)

## Features

| | |
|---|---|
| **Guided setup of devices** | Four steps for phones, computers, servers and guests. QR code or file, and a live check of the connection |
| **Safe handover of profiles** | Through your secret management tool, or with a one-time link that needs a separate code |
| **Controlled access** | Access to everything or only to selected services. On request, the firewall of the server enforces it |
| **Site-to-site connections** | Connect an office, a data centre or a cloud network through one device there |
| **Users and groups** | Administrators manage everything, members see only their own devices. Local accounts with a second factor, OpenID Connect or LDAP |
| **Several WireGuard servers** | Manage them in one page. Additional servers connect by themselves and need no open port for the management |
| **Existing installations** | Take over a running `wg0.conf` without interrupting a connection, or create a new interface |
| **Troubleshooting** | HídVédő reads the messages of WireGuard and explains why a device does not connect |
| **Traceability** | Activity log of all changes and of every opened profile. Changes made outside HídVédő are detected and shown |
| **Automation** | REST API described in OpenAPI 3.2, API tokens with limited permissions, Ansible role |
| **Your appearance** | Own name, logo and colour, light and dark mode. English, German and Hungarian |
| **Terminal** | The most important functions are also available in a [program for the terminal](docs/terminal.md) |

## Screenshots

| Choose what a device may reach | Scan the code and see it connect |
|---|---|
| ![Wizard with selected services](docs/pictures/wizard-reach.png) | ![Wizard with QR code and the state Connected](docs/pictures/wizard-connected.png) |

| A guest opens a one-time link | and receives the profile |
|---|---|
| <img src="docs/pictures/guest-code.png" alt="Page for guests asking for the code" width="300"> | <img src="docs/pictures/guest-profile.png" alt="Page for guests with the QR code" width="300"> |

<details><summary>More screenshots</summary>

**Taking over an existing WireGuard server**

![Import with the devices found and important notes](docs/pictures/import.png)

**Dark mode**

![List of peers in dark mode](docs/pictures/devices-dark.png)

</details>

## How it works

![Overview: people use the server, guests only reach the guest portal. The server passes changes to the agent, and only the agent changes WireGuard. The tunnel between a device and WireGuard never passes through HídVédő.](docs/architecture.svg)

| Component | Task |
|---|---|
| **Server** | Web page and API. Runs without root rights |
| **Agent** | Runs on each WireGuard server and applies the changes. It accepts only a small set of fixed actions |
| **Guest portal** (optional) | Lets guests open one-time links from the internet, while the page itself stays internal |
| **Database** | People, devices, settings and the activity log |
| **Secret management tool** (optional) | Profiles with their keys, and the master key if you wish |

**Your tunnels do not depend on HídVédő.** WireGuard keeps running with its own configuration file, even if HídVédő is stopped or removed.

Details are in [Architecture](docs/architecture.md).

## Requirements

| | |
|---|---|
| **WireGuard server** | Linux with systemd and WireGuard, including the `wg` program. nftables if the firewall is to enforce access |
| **HídVédő server** | The same or another Linux computer, with Podman 5 or newer. Operation without containers is also possible |
| **Database** | None to set up: SQLite is built in. PostgreSQL is supported |
| **Devices** | Every system with a WireGuard app: Linux, BSD, Windows, macOS, Android and iOS |

The agent works with systemd and is therefore limited to Linux. BSD systems can be connected as devices.

## Quick start

```
git clone https://github.com/giroresh/hidvedo && cd hidvedo
deploy/download.sh          # for arm64: deploy/download.sh arm64
ansible-playbook -i my-server, -K --check --diff deploy/ansible/example.yml    # preview, changes nothing
ansible-playbook -i my-server, -K deploy/ansible/example.yml
```

Before you start, open [`example.yml`](deploy/ansible/example.yml) and enter your interface and the address range that HídVédő may use. The [installation guide](docs/admin/installation.md) describes every step, also without Ansible, and the first login.

> [!IMPORTANT]
> Make the page available only in your internal network or through the tunnel, never on the internet. For guests outside, use the [guest portal](docs/admin/configuration.md#guest-portal).

## Security

- **No root rights for the page.** Only the agent may change WireGuard. It checks every value itself and never executes commands from outside.
- **You decide what the agent may do.** After the installation it can only read. Each further permission is granted on the server and can be limited to address ranges. Individual devices can be protected from any change.
- **Second factor for every local and LDAP account:** one-time codes, passkeys or hardware keys. Sensitive actions require a recent login.
- **Keys are always stored encrypted,** in your secret management tool or in the database. If you prefer, they are not stored at all.
- **Nothing is hidden.** The activity log records every change and every opened profile.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Good to know

These properties come from WireGuard itself and apply to every tool that uses the standard apps:

- **A changed profile has to be imported again on the device,** for example after the server received a new key. HídVédő shows which devices are affected before you save.
- **The profile alone does not restrict access,** because the user of a device can edit it. Only a firewall can. HídVédő sets the rules for guests and connected networks, and for every other device on request.
- **WireGuard has no login.** A device stays connected until it is paused, removed or expired, regardless of whether its owner can log in to HídVédő.
- **"Connected" is an estimate.** WireGuard does not report a disconnection. HídVédő therefore shows when a device was last heard.

HídVédő routes only the traffic to your own networks through the tunnel, never all internet traffic. It does not support IPsec or direct connections between devices without a server.

## Documentation

| For | Document |
|---|---|
| **Users** with a device | [User guide](docs/user-guide.md): set up a device, log in, get help |
| **Administrators and operations** | [Administrator guide](docs/admin/README.md): [Installation](docs/admin/installation.md) · [Configuration](docs/admin/configuration.md) · [Administration](docs/admin/administration.md) · [Operation](docs/admin/operation.md) |
| **Integration** | [API](api/README.md) · [Ansible role](deploy/ansible/README.md) |
| **Background** | [Architecture](docs/architecture.md) · [Program for the terminal](docs/terminal.md) · [Contributing](CONTRIBUTING.md) |

## Licence and warranty

HídVédő is free software under the [Mozilla Public License 2.0](LICENSE). You may use it free of charge, also commercially. If you pass on a modified version, the modified source files must be made available under the same licence. This summary does not replace the text of the licence.

HídVédő is under active development and is provided as is, without warranty of any kind.

AI (artificial intelligence) was used to create HídVédő.

The licences of all included libraries are in `LICENCES.txt` next to the programs and at `/licences.txt` in the web page.

WireGuard is a registered trademark of Jason A. Donenfeld. HídVédő is an independent project and is not affiliated with or endorsed by the WireGuard project.
