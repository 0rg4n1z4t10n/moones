# Signing a MoonES release

GitHub Actions builds every release on GitHub's macOS runners and publishes it
when `VERSION` on `master` has no release yet. The release is a universal
(Apple silicon and Intel) build, signed ad hoc and **without** the
`com.apple.developer.endpoint-security.client` entitlement, because a
restricted entitlement only works with a real signature and a provisioning
profile that grants it. Until it is signed, MoonES runs your script's setup and
then stops with `es_new_client(...) failed: 3`.

Each release has these files:

- `MoonES-X.Y.Z-unsigned.pkg`: installs `MoonES.app` to `/Applications`
- `MoonES-X.Y.Z-unsigned.app.zip`: the same app, zipped
- `sign-pkg.sh`: re-signs, repackages, notarizes and staples the installer
- `SHA256SUMS`

## What you need

- A Developer ID Application and a Developer ID Installer certificate in your
  login keychain.
- A Developer ID provisioning profile for the app's identifier with the
  Endpoint Security entitlement. The app already embeds the profile in
  `src/embedded.provisionprofile` (team `598GJZBDVH`, `dev.t0rr3sp3dr0.moones`).
  To use another one, set `PROVISIONING_PROFILE` to its path.
- For notarization, a notarytool keychain profile, stored once with:

  ```sh
  xcrun notarytool store-credentials moones --apple-id YOUR_APPLE_ID --team-id 598GJZBDVH
  ```

## Signing

Download the unsigned PKG and `sign-pkg.sh` from the release, then run:

```sh
chmod +x sign-pkg.sh
NOTARY_PROFILE=moones ./sign-pkg.sh MoonES-X.Y.Z-unsigned.pkg
```

This writes `MoonES-X.Y.Z.pkg` next to the input. The script:

1. expands the PKG and finds `MoonES.app`;
2. builds the entitlements from the embedded profile (the Endpoint Security
   client entitlement plus `com.apple.application-identifier`, which AMFI
   requires);
3. signs `libluajit-5.1.2.dylib`, the executable and the bundle with your
   Developer ID Application identity, the hardened runtime and a secure
   timestamp;
4. rebuilds the installer for `/Applications` and signs it with your Developer
   ID Installer identity;
5. notarizes and staples it when `NOTARY_PROFILE` is set.

Other identities can be chosen with `APP_IDENTITY` and `INSTALLER_IDENTITY`
(for example the full certificate name, or its SHA-1 hash).

## Building and signing locally

`make` still works the way it always did: with LuaJIT installed under
`/usr/local` it signs with the team identifier from the provisioning profile
and notarizes with the `KEYCHAIN_PROFILE` notarytool profile. These variables
change that, on the command line or in `.env`:

| Variable | Effect |
| --- | --- |
| `LUAJIT_PREFIX=dep/luajit` | Build LuaJIT from a pinned source tarball as a universal library instead of using `/usr/local` |
| `SIGNING_IDENTITY=-` | Sign ad hoc, without the entitlement, and skip notarization (what CI does) |
| `DISABLE_NOTARIZATION=1` | Sign with your identity but skip notarization |
| `INSTALLER_IDENTITY=...` | Sign the PKG from `make pkg` (and notarize it unless notarization is off) |

`make pkg` writes `out/MoonES-X.Y.Z.pkg`, and `make test` runs the smoke tests
in `tests/smoke/` against `out/MoonES.app`.
