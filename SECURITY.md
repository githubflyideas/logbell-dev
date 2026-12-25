# Security

## Reporting a vulnerability

Please do not post vulnerability details in a public issue. Submit them through the GitHub repository's **Security → Report a vulnerability** (private vulnerability reporting), with the version, reproduction steps, and impact.

## Supported versions

Only the latest released version is fixed.

## How it protects your data

- An administrator is created on first startup, and the temporary password is shown only once.
- Passwords and tokens in the configuration (notification channel credentials, SNMP community strings and v3 passwords) are stored encrypted, with the key in `secret.key` in the data directory; backup files contain credentials, so keep them safe.
- The web console uses HTTPS by default, and the frontend has a strict CSP (no inline scripts, no inline event handlers).
- Administrative actions are written to an append-only, hash-chained audit log that can be verified for tampering.
- Very few dependencies; `govulncheck` in CI requires zero reachable vulnerabilities.

## Verifying a release

Releases made by the current release workflow carry, next to the binaries:

- `SHA256SUMS`: checksums of every binary and SBOM.
- `SHA256SUMS.sigstore.json`: a Sigstore keyless signature over `SHA256SUMS`, made by the release workflow's GitHub OIDC identity. There is no long-lived signing key to leak.
- `logbell-<version>-<os>-<arch>.cdx.json`: a CycloneDX SBOM per platform.
- A SLSA build provenance attestation for every file in `SHA256SUMS`, stored on GitHub.

To check a download (replace the version and file name):

```sh
# 1. The checksums were signed by this repository's release workflow for a v* tag.
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/githubflyideas/logbell/\.github/workflows/release\.yml@refs/tags/v'
# 2. Your file matches the signed checksums.
sha256sum --ignore-missing -c SHA256SUMS
# 3. Optional: the file was built by GitHub Actions from this repository.
gh attestation verify logbell-vX.Y.Z-linux-amd64 --repo githubflyideas/logbell
```

Every action in the workflows is pinned to a commit SHA (the gate enforces it), and only the publish job can write to the repository.

## What you are responsible for

- **Syslog UDP / TCP (514) has no authentication and no encryption.** Any host that can reach the receiving port can write logs and trigger alerts. Use a firewall to allow only the network segments where your devices live.
- Where devices support it, use **Syslog over TLS (6514)** instead: encrypted in transit; the default certificate is self-signed, so first copy the SHA-256 fingerprint from "System → Receive" and verify it matches on the device before trusting it; when you need to confirm the sender's identity, enable mTLS and require a client certificate.
- The data directory (log database, `secret.key`, audit log) must be accessible only to the user running Logbell. Windows has no Unix file permission bits, so protection depends on the access control of the containing directory.
- Logs may contain sensitive information; keep backups and exports at the same level of protection.
