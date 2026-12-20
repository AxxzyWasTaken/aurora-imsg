# Universal Apple Secure Enclave BAA Signer (`baa_signer`)

Single Objective-C helper that runs on **any genuine Apple device with a Secure Enclave**, including Apple Silicon or Intel T2 Macs (Mac mini, MacBook, Mac Studio, iMac) and jailbroken iPhones and iPads.

It delegates ECDSA-P256-SHA256 signing to the device's Secure Enclave (`DeviceIdentity.framework`, `com.apple.IDS` reference key) so `imsg register` can obtain a routing-trusted ~90-day `ids_cert.der`. The SEP private key never leaves the Secure Enclave.

## Why Private Entitlements Are Required

Apple's `mobileactivationd` rejects unentitled processes calling `DeviceIdentityIssueClientCertificateWithCompletion` with `com.apple.MobileActivation.ErrorDomain Code=-25 ("<name> is not allowed to use this API")`.

To satisfy `mobileactivationd`, the helper binary must:
1. Have basename `identityservicesd` and signing ID `com.apple.identityservicesd`.
2. Carry `com.apple.private.deviceidentity.client` from `entitlements.plist`.

On **macOS**, Apple officially supports running locally entitled binaries on Macs you own by disabling SIP and AMFI from macOS Recovery (no jailbreak needed). On **iOS**, a jailbreak permits signing with `ldid`.

> [!CAUTION]
> **Do not disable SIP/AMFI permanently on your everyday Mac.**
> On stock macOS with SIP + AMFI enabled, `mobileactivationd` rejects unentitled callers (`Code=-25`) and AMFI blocks third-party binaries from carrying `com.apple.private.*` entitlements.
>
> Recommended setups that keep your everyday Mac at 100% stock security:
> - **Spare jailbroken iPhone/iPad dongle** (~$40–$80 used iPhone 7/8/X on palera1n): unattended ~90-day auto-renewal over SSH/HTTP with zero Mac security changes.
> - **Dedicated lab Mac mini** (SIP/AMFI off only on the isolated machine): unattended ~90-day auto-renewal over SSH/HTTP.
> - **Temporary SIP toggle on an existing Mac**: disable SIP for 5 minutes to run `imsg register`, then re-enable SIP immediately (works for ~90 days; manual renewal required).

You do not need a new or unregistered Mac. Running `baa_signer` on an existing Mac mini or MacBook does not touch macOS `Messages.app` or `identityservicesd`. `imsg` registers as a separate device on your Apple ID with its own APNs push token and PQ3 keys.

## Option 1: macOS (Mac mini, MacBook, Mac Studio, iMac)

Requires an Apple Silicon or Intel T2 Mac with SIP disabled and AMFI boot-arg set (from macOS Recovery Terminal: `csrutil disable` and `sudo nvram boot-args="amfi_get_out_of_my_way=1"`, then reboot).

```bash
./build-macos.sh
./build-macos/identityservicesd self-test
```

Expected output:

```json
{"leaf_bytes":...,"intermediate_bytes":...,"sig_bytes":...,"verified":true}
```

Use directly on the Mac or over SSH from Linux:

```bash
# On the Mac itself:
imsg register --handle you@example.com --baa-cmd "/path/to/build-macos/identityservicesd"

# From a Linux server over SSH:
imsg register --handle you@example.com --baa-cmd "ssh user@mac-mini /path/to/identityservicesd"
```

## Option 2: Jailbroken iPhone or iPad (iOS 15–18+)

```bash
./build-ios.sh
scp build-ios/identityservicesd mobile@<device-ip>:/var/jb/usr/local/bin/identityservicesd
ssh mobile@<device-ip> /var/jb/usr/local/bin/identityservicesd self-test
```

Use with `imsg`:

```bash
imsg register --handle you@example.com --baa-cmd "ssh mobile@<device-ip> /var/jb/usr/local/bin/identityservicesd"
```

## Option 3: HTTP Signing Service (`--baa-url`)

Run the signer as a loopback HTTP server on your Mac mini or iOS device (forward via SSH tunnel or private tailnet):

```bash
./identityservicesd serve 8787 "<random-bearer-token>"
```

Use from any host:

```bash
imsg register --handle you@example.com \
  --baa-url "http://127.0.0.1:8787" \
  --baa-token "<random-bearer-token>"
```

## Helper Wire Protocol (`imsg::ids::RemoteBaaSigner`)

| Mode | Request | JSON Response |
| --- | --- | --- |
| CLI certs | `<cmd> certs` | `{"leaf_der_b64": "...", "intermediate_der_b64": "..."}` |
| CLI sign | `<cmd> sign <base64_payload>` | `{"sig_der_b64": "..."}` |
| CLI test | `<cmd> self-test` | `{"leaf_bytes": N, "intermediate_bytes": N, "sig_bytes": N, "verified": true}` |
| HTTP certs | `GET /certs` (`Authorization: Bearer <tok>`) | `{"leaf_der_b64": "...", "intermediate_der_b64": "..."}` |
| HTTP sign | `POST /sign` (`{"data_b64": "..."}`) | `{"sig_der_b64": "..."}` |
