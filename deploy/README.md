# Installation files

This folder contains everything needed to build and install HídVédő. The [installation guide](../docs/admin/installation.md) describes how to use it.

| Path | Content |
|---|---|
| `download.sh` | Fetches the finished programs of this version into `../build` |
| `build.sh` | Builds the programs and images into `../build`, requires only Podman |
| `ansible/` | [Ansible role](ansible/README.md), recommended for the installation |
| `container/` | `Containerfile` for all images |
| `quadlet/` | Server and guest portal as containers |
| `systemd/` | Agent, connection of further WireGuard servers, sockets, and the server and guest portal without containers |
| `systemd/agent-permissions/` | One file for each [permission of the agent](../docs/admin/configuration.md#permissions-of-the-agent) |
| `sysusers.d/`, `tmpfiles.d/` | System users and folders |
| `licences.sh` | Collects the licences of all included libraries |

Do not edit these files for your own settings, because an update replaces them. See [Where settings belong](../docs/admin/configuration.md#where-settings-belong).
