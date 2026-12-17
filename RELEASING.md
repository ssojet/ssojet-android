# Releasing

Releases of `com.ssojet:ssojet-android-core`, `com.ssojet:ssojet-android` and `com.ssojet:ssojet-android-compose` are published to Maven Central through the
[Central Portal](https://central.sonatype.com) by
`.github/workflows/release.yml` when a `v*` tag is pushed. Every artifact
is signed with PGP.

## One-time setup

1. **Central Portal namespace.** Sign in at https://central.sonatype.com,
   open Namespaces, add `com.ssojet` and verify it (a DNS TXT record on
   `ssojet.com` with the code the Portal shows).
2. **Portal user token.** In the Portal: account menu, View Account,
   Generate User Token. It gives a token username and a token password (not
   the login).
3. **Signing key.** Create a PGP key for SSOJet releases (for example
   `gpg --quick-gen-key "SSOJet <security@ssojet.com>" rsa4096 sign 2y`)
   and publish the public key, which Central checks:

   ```sh
   gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
   gpg --keyserver keys.openpgp.org --send-keys <KEY_ID>
   ```
4. **GitHub environment and secrets.** In this repository: Settings,
   Environments, New environment, name `maven-central` (optionally limit it
   to tags matching `v*` and add required reviewers). Add these environment
   secrets:

   | Secret | Value |
   |---|---|
   | `MAVEN_CENTRAL_USERNAME` | token username from step 2 |
   | `MAVEN_CENTRAL_PASSWORD` | token password from step 2 |
   | `MAVEN_GPG_PRIVATE_KEY` | output of `gpg --armor --export-secret-keys <KEY_ID>` |
   | `MAVEN_GPG_PASSPHRASE` | the key's passphrase |

## Releasing a version

1. Set the version in `gradle.properties (`VERSION_NAME`)` and update `CHANGELOG.md`, in a pull
   request. Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

The workflow fails without publishing if the tag (minus the `v`) differs from
the project version, or if the checks or tests fail. It uploads one bundle
with `publishingType=AUTOMATIC`, so a bundle that passes Central's validation
is released without a manual step, and waits up to 30 minutes for it to reach
PUBLISHED. Deployments are listed at
https://central.sonatype.com/publishing/deployments.
