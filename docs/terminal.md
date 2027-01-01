# Program for the terminal

`hidvedo-tui` provides the most important functions in the terminal, also through SSH:

- List of devices with their connection state, search and details
- Connect a phone, computer, server or guest, with QR code or file
- Pause, resume, remove, new key, one-time link
- State of all components

Other tasks, such as changing the access of a device, connecting another network, or the settings, are done in the web page.

## Installation

The program runs on your own computer and requires neither an installation nor root rights. It uses the API and must therefore be able to reach the page.

```
install -m 755 build/hidvedo-tui ~/.local/bin/
hidvedo-tui https://vpn.example.com:8733
```

The address is remembered for the next start. `hidvedo-tui -help` shows all options.

[`deploy/download.sh`](../deploy/download.sh) fetches the program for Linux into the folder `build`. For other systems:

```
GOOS=darwin go build ./cmd/hidvedo-tui      # also: windows, freebsd, openbsd, netbsd
```

## Login

| Your account | Login |
|---|---|
| Local or LDAP, with one-time codes | Name, password and code. The session ends when you close the program |
| Login service, or only passkeys | API token, because these logins need a browser |

An administrator creates API tokens in the web page under **Users**. Required permissions:

| To | Permissions |
|---|---|
| View devices | `peers:read` |
| Use all functions | `peers:read`, `peers:write`, `profiles:read`, `share:write`, `interfaces:read`, `services:read`, `users:read` |

A token replaces password and second factor, and the activity log shows the name of the token instead of the person. Store it accordingly. You can enter it at the login or keep it in a file that only you can read:

```
chmod 600 ~/.config/hidvedo/token
hidvedo-tui -token-file ~/.config/hidvedo/token
```

## Good to know

- **Certificate:** if the server uses the certificate created by HídVédő, the program shows its fingerprint once for comparison and remembers it. If the certificate changes, the program asks again.
- **Encryption:** connections without HTTPS are only possible to the same computer.
- **QR code:** the window needs about 70 columns and 40 rows. A smaller font helps.
- **Stored data:** `~/.config/hidvedo/servers.json` contains the address and the fingerprint, but no password and no token.
