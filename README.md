> [!NOTE]
> The fix is included in version 26.07.54 and later releases.

# Oracle CX Sales for Android, Trust store poisoning via file overwrite

| Field | Details |
| --- | --- |
| VulnCheck ID | `05668b95-4caa-4db8-9e59-654ab0a31269` |
| Reported affected release | Oracle CX Sales for Android `26.04.02` |
| Android package | `com.oracle.cxm.salescloud` |
| Date | July 2026 |



## Summary

A locally installed Android app with no requested permissions can cause Oracle CX Sales to overwrite an existing file in its private `files/` directory. The Oracle IDM Mobile SDK keeps a TLS trust store in that same directory and protects it with a hardcoded password derived from the filename.

Replacing the trust store can change which certificate authorities the SDK trusts. An attacker who can also intercept the victim's network traffic could then gain access to credentials or session tokens on affected connections.

> [!IMPORTANT]
> The reported account takeover scenario requires both a malicious app on the device and a network interception position while the victim uses Oracle CX Sales. The file overwrite alone does not establish account takeover.

## Technical findings

### 1. The share handler accepts a caller-controlled filename

The exported `SendIntentActivity` handles `ACTION_SEND` and `ACTION_SEND_MULTIPLE` for `image/*`, `application/*`, and `video/*`. The Capacitor layer in `shareUtils.js` calls `SendIntent.checkSendIntentReceived()` to process incoming shares.

In the `de.mindlib` send-intent component, `SendIntent.copyfile()` reads the incoming content provider's `_display_name` and passes it to `Context.openFileOutput(name, 0)`. An existing file with that name can be overwritten. The separate `File(getFilesDir(), name)` object supplies the return URI only.

Android rejects names containing `/` in this API. The reporter found no way to write outside the root of `files/` and classified the issue as [CWE-73, External Control of File Name or Path](https://cwe.mitre.org/data/definitions/73.html). The reported behavior does not establish directory traversal (CWE-22).

### 2. The SDK trusts a replaceable local certificate store

The Oracle IDM Mobile SDK loads `omTrustStore.bks` from the root of `files/` using `openFileInput()`. The hardcoded password matches the filename, so the store's integrity check cannot reliably distinguish an authorized store from a replacement.

`OMTrustManager` first checks the server certificate chain against Android's system trust anchors. If that check fails, `checkServerTrustedLocally()` checks the chain against the local store. A replacement store can therefore expand the set of certificate authorities accepted by the SDK.

### Certificate pinning

The reporter found no effective certificate pinning on the examined IDM, OAuth, token, and REST connections in version `26.04.02`. The review identified neither pin sets in Android's network security configuration nor use of OkHttp's `CertificatePinner` on those paths.


The report identifies Oracle CX Sales for Android `26.04.02`. Other apps using the same SDK implementation may share the trust store weakness. Exposure to the full chain depends on whether an app also allows the store to be replaced. The report does not identify the SDK build, other affected releases, or a confirmed fixed version.

## Recommended remediation

### Share handler maintainers

- Generate a unique internal filename for each incoming share. Keep the provider's display name as metadata only.
- Store incoming files in a dedicated directory and prevent overwrites of existing files.
- Return a `content://` URI through Android's `FileProvider` with only the access needed by the recipient.

### Oracle IDM Mobile SDK maintainers

- Move trust material into a dedicated private directory outside the share handler's write scope.
- Remove the filename-derived password. Protect store integrity with a per-installation secret or key secured by Android Keystore where supported.
- Review whether local trust anchors are necessary. Restrict any required fallback to explicitly authorized trust anchors and endpoints.

### Oracle CX Sales maintainers

- Integrate corrected versions of the share handler and IDM SDK when available.
- Verify that imported files cannot replace trust material and that affected connections reject unauthorized certificate chains.
- Consider public-key pinning for backend endpoints as defense in depth, with backup pins and a rotation plan.
