# User guide

This guide is for everyone who uses a device with HídVédő. You need no previous knowledge of WireGuard. If you manage HídVédő for others, see the [Administrator guide](admin/README.md).

- [What it is for](#what-it-is-for)
- [Set up a phone or tablet](#set-up-a-phone-or-tablet)
- [Set up a computer](#set-up-a-computer)
- [You received a link](#you-received-a-link)
- [Log in for the first time](#log-in-for-the-first-time)
- [Your devices](#your-devices)
- [If your device was lost](#if-your-device-was-lost)
- [If it does not connect](#if-it-does-not-connect)
- [Questions](#questions)

## What it is for

A tunnel connects your phone or computer securely with the network of your organisation, wherever you are. The **WireGuard** app on your device creates this tunnel. It needs a **profile**: a small file with settings and a secret key. In HídVédő you receive the profile and see whether your device is connected.

**Treat a profile like a password.** Whoever has it can connect as your device. Do not send it by mail or chat, and use a separate profile for each device.

## Set up a phone or tablet

Your administrator adds the device. Then:

1. Install the app **WireGuard** from the app store of your device.
2. Open HídVédő on a computer, log in, and select your device under **My devices**.
3. Show the QR code.
4. In the WireGuard app, tap **+** and scan the code.
5. Switch on the tunnel. HídVédő shows **Connected**.

If you have opened HídVédő on the phone itself, select **I'm on this phone right now**, save the file and import it into the app.

## Set up a computer

1. Install the WireGuard app. It is available at [wireguard.com/install](https://www.wireguard.com/install/).
2. Log in to HídVédő on this computer, select your device and save the file.
3. Import the file into the WireGuard app and switch on the tunnel.
4. Delete the downloaded file.

## You received a link

Your administrator can give you a profile without an account. You receive two things separately: a **link** and a **code**.

1. **First install the WireGuard app**, because the profile is shown only once.
2. Open the link and enter the code.
3. If the app is on another device, show the QR code and scan it. Otherwise, save the file and import it.
4. Switch on the tunnel.

If the page says that the link was already used, and it was not you, inform the person who sent it immediately.

## Log in for the first time

Your administrator tells you how to log in:

| Login | How it works |
|---|---|
| **Start code** | Select **I have a start code**, enter your name and the code, and choose a password with at least 12 characters |
| **Login service of your organisation** | Select the button of the service and log in there as usual |
| **LDAP** | Log in with the name and password you already use in your organisation |

Unless your organisation's login service takes care of it, HídVédő then asks for a **second factor**. It protects your account even if someone knows your password. You can use:

- an app that creates one-time codes, or
- a passkey or a hardware key.

**Register two second factors** under your name at the top right. If one is lost, you can still log in with the other. If you have lost all of them, your administrator can reset them.

## Your devices

Under **My devices** you see your own devices and those of your groups.

| State | Meaning |
|---|---|
| **Connected** | The device was heard within the last three minutes |
| **Last heard …** | The device is not connected at the moment, or it is not sending anything |
| **Waiting for first contact** | The profile has not been used yet |
| **Needs a new profile** | Something has changed on the server, see below |
| **Paused** | The device cannot connect until it is resumed |
| **Expired** | The access has ended. Contact your administrator |

Select a device to show its profile, pause it or resume it. If an administrator paused it, only an administrator can resume it. To add, change or remove a device, contact your administrator.

Showing a profile is recorded in the activity log. HídVédő may ask you to log in again first.

**Needs a new profile:** the WireGuard app does not notice changes on the server. Delete the old profile in the app and import the new one. If the note does not disappear afterwards, select **The device has the new profile**.

## If your device was lost

1. Log in to HídVédő from another device and **pause** the lost device. It is disconnected immediately.
2. Inform your administrator. They remove the device or give it a new key.

If you cannot log in, contact your administrator directly.

## If it does not connect

Try the following, in this order:

1. Is the tunnel switched on in the WireGuard app?
2. Is the device connected to the internet?
3. Try another network, for example mobile data instead of Wi-Fi. Some networks block such connections.
4. Check in HídVédő whether the device is paused, expired or needs a new profile.
5. Check the date and time of the device.
6. Import the profile again.

If this does not help, tell your administrator the name of the device, the time and the network you were in.

## Questions

**Does all my internet traffic go through the tunnel?**
No. Only connections to the networks of your organisation use the tunnel.

**What can my administrator see?**
When your device was last connected, from which internet address it is connected at the moment, and what you did in HídVédő itself, for example logins and opened profiles. HídVédő does not record which pages or services you use.

**The app shows "on", but nothing works.**
WireGuard does not report a missing connection. The app also shows "on" if your device is paused. Look at its state in HídVédő.

**Can I use a profile on two devices?**
No. The devices would interrupt each other. Ask for a second profile.

**Do I have to do anything if HídVédő is unavailable?**
No. Existing tunnels keep working.
