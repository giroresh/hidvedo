# Installation

- [Requirements](#requirements)
- [Download](#download)
- [Build it yourself](#build-it-yourself)
- [Install with Ansible](#install-with-ansible)
- [Install step by step](#install-step-by-step)
- [First login](#first-login)

The installation does not change your WireGuard configuration, running tunnels, firewall, proxy or DNS.

## Requirements

| | |
|---|---|
| Operating system | Linux with systemd, on amd64 or arm64 |
| WireGuard | The program `wg`, and `wg-quick` for new interfaces. An existing interface can be taken over |
| Podman | Version 5 or newer, for the operation in containers |
| nftables | Only if the firewall is to enforce access |
| Ansible | Version 2.15 or newer, only for the installation with Ansible |

## What is installed

| Component | Operation | Reason |
|---|---|---|
| Server | Container or systemd service | Needs no special rights on the host |
| Agent | Always a systemd service | Needs access to WireGuard, its files and the system log. A container would need so many exceptions that it would offer no protection |
| Guest portal (optional) | Container or systemd service | Has no network access of its own. systemd passes the open port to it |

The images contain only the program itself (`scratch`): no shell, no package manager and no operating system libraries.

## Download

```
git clone https://github.com/giroresh/hidvedo && cd hidvedo
deploy/download.sh          # for arm64: deploy/download.sh arm64
```

The script fetches the programs of this version into the folder `build` and compares their checksum. Podman fetches the images during the installation:

| Image | Content |
|---|---|
| `ghcr.io/giroresh/hidvedo` | Server |
| `ghcr.io/giroresh/hidvedo-portal` | Guest portal |

Both are available for amd64 and arm64. Everything is built by [GitHub](https://github.com/giroresh/hidvedo/actions/workflows/release.yml) from the source code of the version.

Keep the folder `build` until the next update, so that you can return to this version if necessary.

## Build it yourself

This step is optional, for example if your server cannot reach `ghcr.io`.

```
deploy/build.sh          # for arm64: deploy/build.sh arm64
```

The script requires only Podman and creates the programs and images in the folder `build`. Then use your own images:

- **With Ansible:** set `hidvedo_image_archive`, and for the guest portal `hidvedo_portal_image_archive`, to the `.tar` files in `build`.
- **Step by step:** instead of `podman pull`, load the image and give it the name from the container file:
  ```
  podman load -i ../build/hidvedo.tar
  podman tag localhost/hidvedo:0.0.1 ghcr.io/giroresh/hidvedo:0.0.1
  ```
  For the guest portal, do the same with `hidvedo-portal`.

## Install with Ansible

This is the recommended way. The role can be repeated at any time and changes only what differs.

1. Enter your interface and address range in [`example.yml`](../../deploy/ansible/example.yml).
2. Preview the changes:
   ```
   ansible-playbook -i my-server, -K --check --diff deploy/ansible/example.yml
   ```
3. Install:
   ```
   ansible-playbook -i my-server, -K deploy/ansible/example.yml
   ```

All settings are described in the document about the [Ansible role](../../deploy/ansible/README.md). Continue with the [first login](#first-login).

## Install step by step

Copy the folders `deploy` and `build` to the server and run all commands as root in the folder `deploy`.

**1. Users and folders**

```
install -m 644 sysusers.d/hidvedo.conf /etc/sysusers.d/
install -m 644 tmpfiles.d/hidvedo.conf /etc/tmpfiles.d/
systemd-sysusers
systemd-tmpfiles --create hidvedo.conf
id -u hidvedo hidvedo-portal
```

The last command must show `733` and `734`. If these numbers are already in use on your system, adjust `User=` and `Group=` in an [own settings file](configuration.md#where-settings-belong) of the containers.

**2. Agent**

Replace `wg0` with the name of your interface. Several names are separated by commas.

```
install -m 755 ../build/hidvedo-agent /usr/local/bin/
install -m 644 systemd/hidvedo-agent.{service,socket} /etc/systemd/system/
echo 'HIDVEDO_AGENT_INTERFACES=wg0' > /etc/hidvedo/agent.env
systemctl daemon-reload
systemctl enable --now hidvedo-agent.socket
```

The agent can now read WireGuard but not change anything. It starts as soon as the server needs it. To manage devices in the page, grant the [permissions](configuration.md#permissions-of-the-agent) you need.

**3. Server**

As a container:

```
podman pull ghcr.io/giroresh/hidvedo:0.0.1
install -D -m 644 -t /etc/containers/systemd quadlet/hidvedo.{container,network}
systemctl daemon-reload
systemctl start hidvedo.service
```

The service starts automatically with the computer. `systemctl enable` is not needed for it.

Or without a container:

```
install -m 755 ../build/hidvedo /usr/local/bin/
install -m 644 systemd/hidvedo.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hidvedo.service
```

Both services have the same name. **Install only one of them.**

## First login

1. The page is initially available only on the server itself. Open a connection from your computer:
   ```
   ssh -L 8733:127.0.0.1:8733 my-server
   ```
2. Show the setup code and the fingerprint of the certificate on the server:
   ```
   journalctl -u hidvedo
   ```
   To show the code again: `podman exec hidvedo /hidvedo setup-code`, or without a container `sudo -u hidvedo hidvedo setup-code`.
3. Open `https://localhost:8733`. Your browser warns because HídVédő created the certificate itself. Compare the fingerprint before you continue.
4. Enter the setup code, choose your name and password, and register a second factor. Passkeys require the [final address of the page](configuration.md#access-to-the-page), so start with one-time codes.
5. The page then lists the remaining steps, see [Administration](administration.md#first-steps).

Next, configure how your users [reach the page](configuration.md#access-to-the-page), and set up a [backup](operation.md#backup).
