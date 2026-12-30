# passkey-probe

Throwaway test page for the opgate broker design. It checks, per platform:

- whether the passkey provider (1Password on iOS and macOS) registers and signs for the origin
- whether a server-side signature over a request-bound challenge verifies
- whether the WebAuthn PRF extension is supported (`prf_enabled` at registration, `prf: present|absent` on approve)
- whether PRF returns identical bytes for the same salt across approvals (`prf_stable: first|true|false`, tracked per credential and platform)
- whether one credential returns the same PRF bytes on different platforms (`prf_cross_platform: n/a|match|differ`)

The PRF output is never logged or returned. The server keeps only a SHA-256 of the last output per credential and platform, in memory.

## Run

```
RP_ID=host.example.net ORIGIN=https://host.example.net:8792 PORT=8791 node server.mjs
tailscale serve --bg --https=8792 http://127.0.0.1:8791
```

`RP_ID` and `ORIGIN` are required. `RP_ID` must be the hostname of `ORIGIN`. `PORT` defaults to 8791. Registered credentials (public keys only) go to `creds.json` next to the script, or to `DATA`.

Open the origin on each device, register a passkey, then approve twice. Read the Result box or the server log.

## Tear down

```
tailscale serve --https=8792 off
```

Stop the server, delete `creds.json`, and delete the probe passkey from the passkey provider.
