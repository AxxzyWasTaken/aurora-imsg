[<- Prev: 04. GrandSlam SRP and 2FA](04-grandslam-srp-and-2fa.md) · [Cookbook Index](README.md) · [Next: 06. IDS Registration and BAA ->](06-ids-registration-and-baa.md)

# 05. MobileMe (MME) Delegates and Service Tokens

| Property | Value |
| --- | --- |
| **Apple Framework** | `AppleAccount.framework` (`AALoginDelegatesRequest`) |
| **Endpoints** | `https://setup.icloud.com/setup/iosbuddy/loginDelegates`<br/>`https://setup.icloud.com/setup/get_account_settings` |
| **Outputs** | IDS `auth-token`, `profile-id`, `realm-user-id`, `mmeAuthToken`, `cloudKitToken` |
| **Hardware Required** | No (100% pure software) |
| **Rust Module** | `src/mme.rs` |

GrandSlam authenticates the Apple ID, while MobileMe (`setup.icloud.com`) issues the service credentials that IDS, CloudKit, and iCloud Keychain require.

## Token Exchange Flow

```mermaid
sequenceDiagram
  participant C as Client
  participant M as setup.icloud.com

  Note over C: Combine GS token (com.apple.gs.icloud.auth) + Anisette + NAC stamp
  C->>M: POST /setup/iosbuddy/loginDelegates (Basic Auth + X-Mme-Nas-Qualify)
  M-->>C: com.apple.private.ids (auth-token, realm-user-id)<br/>com.apple.mobileme (mmeAuthToken, cloudKitToken)
  C->>M: POST /setup/get_account_settings (Basic dsid:mmeAuthToken)
  M-->>C: escrowProxyUrl, iCDPEnabled, pcsDeleted, 42 dataclass URLs
```

## Apple Binary Locations and Disassembly

On macOS and iOS, `AppleAccount.framework` (`/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount`) handles all MME delegate calls.

| Class | Selector | Role |
| --- | --- | --- |
| `AALoginDelegatesRequest` | `-[AALoginDelegatesRequest urlString]` | Resolves `loginDelegates` URL from iCloud config plist |
| `AALoginDelegatesRequest` | `-[AALoginDelegatesRequest urlRequest]` | Builds `POST` plist with `delegates` dict and `X-Mme-Nas-Qualify` |
| `AALoginDelegatesResponse` | `-[AALoginDelegatesResponse responseParametersForServiceIdentifier:]` | Extracts per-delegate `service-data` dictionary |
| `AAAccountConfigurationRequest` | `-[AAAccountConfigurationRequest urlString]` | Fetches `https://setup.icloud.com/configurations/init` bag |
| `AAGetAccountSettings` | `getAccountSettings` | Fetches `escrowProxyUrl`, `iCDPEnabled`, `pcsDeleted`, and 42 dataclasses |

### Annotated ARM64 Disassembly

```armasm
; AppleAccount: -[AALoginDelegatesRequest urlRequest]
; Attaches Basic auth (altDSID/email + GS token), Anisette headers, and Absinthe NAC stamp.
bl      _objc_msgSend$aa_addBasicAuthorizationHeaderWithAccount:preferUsingPassword:
mov     x0, x19
bl      _objc_msgSend$aa_addDeviceInternalDevHeaderIfEnabled
mov     x0, x19
bl      _objc_msgSend$aa_addLoggedInAppleIDHeaderWithAccount:
; Attach X-Mme-Nas-Qualify from AKAbsintheSigner (v5 517 B or v7 597 B base64)
adrp    x2, @"X-Mme-Nas-Qualify"@PAGE
add     x2, x2, @"X-Mme-Nas-Qualify"@PAGEOFF
mov     x1, x22                           ; base64(validation_data)
mov     x0, x19                           ; NSMutableURLRequest *
bl      _objc_msgSend$setValue:forHTTPHeaderField:
```

## Step-by-Step Reimplementation Procedure

### Step 1: Prepare Tokens and Choose Endpoint (v1 vs v2)

1. Extract the PET token (`com.apple.gs.idms.pet`) from `X-Apple-PE-Token` or `spd["t"]`.
2. Choose between the two MME login endpoints:

| Mode | Endpoint | NAC Stamp (`X-Mme-Nas-Qualify`) | Auth Placement | Extra Outputs |
| --- | --- | --- | --- | --- |
| **v1 (default)** | `POST /setup/iosbuddy/loginDelegates` | Optional (517 B v5 if sent) | Basic `email:PET` + `apple-id`/`password` in body | `ids` + `mobileme` tokens |
| **v2 (`MME_V2=1`)** | `POST /setup/signin/v2/login` | Required (597 B v7 matching `X-Mme-Client-Info`) | Basic `email:PET` header only | Full dataclass config including `escrowProxyUrl` |

3. Format `X-Mme-Client-Info` consistently across the HTTP header and the v7 NAC stamp:

```http
X-Mme-Client-Info: <{hw_model}> <macOS;{os_version};{os_build}> <com.apple.AOSKit/282 (com.apple.accountsd/113)>
```

> [!WARNING]
> On MME v2, Apple rejects a mismatched hardware session or `X-Mme-Client-Info` string with `ICLOUD_UNSUPPORTED_DEVICE`.

### Step 2: Call `loginDelegates` (v1) or `signin/v2/login` (v2)

```http
POST /setup/iosbuddy/loginDelegates HTTP/1.1
Host: setup.icloud.com
Authorization: Basic {base64(email + ":" + pet_token)}
X-Apple-ADSID: {adsid}
Content-Type: application/x-plist
Accept-Encoding: gzip
User-Agent: com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0
X-Mme-Client-Info: {client_info}
X-Mme-Device-Id: {unique_device_id}
X-Apple-I-MD: {anisette_otp}
X-Apple-I-MD-M: {anisette_mid}
X-Apple-I-MD-RINFO: {rinfo}
X-Apple-I-MD-LU: {local_user_uuid}
X-Apple-I-SRL-NO: {serial_number}
X-Apple-I-Client-Time: {ISO-8601 UTC}
X-Apple-I-TimeZone: {timezone}
X-Apple-Locale: {locale}
X-Mme-Nas-Qualify: {base64(nac_validation_data_v7)}
```

#### v1 Request Body (`iosbuddy/loginDelegates`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>apple-id</key><string>user@example.com</string>
  <key>client-id</key><string>{unique_device_id}</string>
  <key>delegates</key>
  <dict>
    <key>com.apple.mobileme</key><dict/>
    <key>com.apple.private.ids</key>
    <dict>
      <key>protocol-version</key><string>4</string>
    </dict>
  </dict>
  <key>password</key><string>{pet_token}</string>
</dict>
</plist>
```

#### v2 Request Body (`signin/v2/login`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>protocolVersion</key><string>1.0</string>
  <key>userInfo</key>
  <dict>
    <key>client-id</key><string>{unique_device_id}</string>
    <key>language</key><string>en-US</string>
    <key>timezone</key><string>America/Los_Angeles</string>
  </dict>
  <key>delegates</key>
  <dict>
    <key>com.apple.mobileme</key><dict/>
    <key>com.apple.private.ids</key>
    <dict>
      <key>protocol-version</key><string>4</string>
    </dict>
  </dict>
</dict>
</plist>
```

### Step 3: Parse Delegate Credentials

Verify `delegates.<service>.status == 0` for each service:

| Delegate Key | Extracted Fields | Consumer |
| --- | --- | --- |
| `com.apple.private.ids` | `service-data.auth-token`, `profile-id`, `realm-user-id` (`D:<dsid>`) | `authenticateDS` (Chapter 06) |
| `com.apple.mobileme` | `service-data.tokens.mmeAuthToken`, `cloudKitToken`, `dsPrsID` | CloudKit & account settings (Chapter 11) |

### Step 4: Fetch Account Settings (`get_account_settings`)

```http
POST /setup/get_account_settings HTTP/1.1
Host: setup.icloud.com
Authorization: Basic {base64(dsid + ":" + mmeAuthToken)}
X-Apple-I-MD: {anisette_otp}
X-Apple-I-MD-M: {anisette_mid}
X-Apple-I-MD-RINFO: {rinfo}
```

Extract `escrowProxyUrl`, `iCDPEnabled`, `pcsDeleted`, and the `com.apple.mobileme` dataclass map (42 services).

## Reference Implementation in `imsg`

| Module | Key Items |
| --- | --- |
| `src/mme.rs` | `MmeClient`, `CloudKitSession`, `AccountPolicy`, `AccountSettingsBundle`, `delegate_login`, `delegate_login_v1`, `delegate_login_v2`, `get_account_settings` |

## Verification Checklist

- [ ] Run `cargo test mme` to verify delegate plist encoding and response parsing.
- [ ] Run `imsg zones` on a signed-in session and confirm `escrowProxyUrl` and CloudKit zone lists return HTTP 200.
- [ ] Confirm `auth-token`, `profile-id`, and `realm-user-id` are present before running `imsg auth-cert`.

---

[<- Prev: 04. GrandSlam SRP and 2FA](04-grandslam-srp-and-2fa.md) · [Cookbook Index](README.md) · [Next: 06. IDS Registration and BAA ->](06-ids-registration-and-baa.md)
