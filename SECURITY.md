# Security policy

## Supported versions

The server is before its first stable release. Security fixes go to the `main` branch and to
the newest release; please update before reporting.

| Version | Supported |
|---|---|
| `main` and the newest release ([releases](https://github.com/CommSCraft-org/CommSCraft-Core/releases)) | yes |
| every older release | no |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/CommSCraft-org/CommSCraft-Core/security/advisories/new)
(also under *Security › Advisories* of the repository). Do not open a public issue, pull request
or discussion for a vulnerability.

Please include the version or commit, the affected component, steps to reproduce and the impact
you expect. Use synthetic accounts and data only: no real credentials, server names, captures or
logs of a real deployment.

## What happens next

1. **Acknowledgement:** within 7 days.
2. **Assessment:** within 14 days we tell you whether we accept the report and how severe we
   rate it.
3. **Fix:** as soon as possible; for a critical or high severity issue we aim for 30 days,
   otherwise for the next regular release.
4. **Disclosure:** coordinated with you. The advisory is published together with or after the
   fix, normally within 90 days of the report. You are credited unless you ask not to be.

If you get no acknowledgement within 7 days, please add a comment to your private report.

## Scope

In scope: the code in this repository, the container image, the Helm chart and the release files
published here. Out of scope: the CommSCraft Connect client (report to its
[repository](https://github.com/CommSCraft-org/CommSCraft-Connect/security/advisories/new)), Skype for
Business Server and other Microsoft products (report those to Microsoft), and vulnerabilities
in distribution packages of system libraries (report those to the distribution; the image is
rebuilt with their fixes).

## Verifying release files

Release files are built by the `supply-chain` workflow from the tagged commit. They are scanned
with Trivy, described by CycloneDX SBOMs (the program's crates, and the image), signed with
Sigstore keyless signing, and covered by a GitHub build provenance attestation:

```
cosign verify-blob --bundle FILE.sigstore.json \
  --certificate-identity https://github.com/CommSCraft-org/CommSCraft-Core/.github/workflows/supply-chain.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com FILE
gh attestation verify FILE --repo CommSCraft-org/CommSCraft-Core
```

The DEB and RPM packages are built by the `packages` workflow, each in its own distribution's
container, and signed and attested by that workflow. Verify a package before installing it
(the packages carry no OpenPGP signature yet):

```
cosign verify-blob --bundle PACKAGE.sigstore.json \
  --certificate-identity https://github.com/CommSCraft-org/CommSCraft-Core/.github/workflows/packages.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com PACKAGE
gh attestation verify PACKAGE --repo CommSCraft-org/CommSCraft-Core \
  --signer-workflow CommSCraft-org/CommSCraft-Core/.github/workflows/packages.yml
```

How the server is built to be secure is described in [`docs/security.md`](docs/security.md).
