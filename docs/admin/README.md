# Administrator guide

This guide is for the people who install, configure and operate HídVédő. The people who only use a device find everything they need in the [User guide](../user-guide.md).

| Chapter | Content | For |
|---|---|---|
| [Installation](installation.md) | Requirements, installation with Ansible or step by step, first login | Operations |
| [Configuration](configuration.md) | Permissions of the agent, access to the page, certificates, databases, login, further servers | Operations |
| [Administration](administration.md) | Devices, networks, services, users and settings in the web page | Administrators |
| [Operation](operation.md) | Updates, backup, restore, monitoring, troubleshooting, removal | Operations |

**Two kinds of administrators.** An administrator of HídVédő manages devices and users in the web page. What HídVédő may do on a WireGuard server is decided only by someone with root rights there. This separation is intended: even if somebody gains access to the page, they cannot extend its permissions.

See also: [Program for the terminal](../terminal.md), [API](../../api/README.md), [Ansible role](../../deploy/ansible/README.md), [Architecture](../architecture.md).
