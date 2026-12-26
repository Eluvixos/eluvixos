# Security Policy

## Reporting a vulnerability

- **Contact:** email `security@eluvix.com` or submit a confidential report
  via [GitHub Private Vulnerability Reporting](https://github.com/Eluvixos/eluvixos/security/advisories/new).
- **Do not open a public issue** for a suspected vulnerability. Public
  issues are for ordinary bugs; a security report in a public issue
  discloses the flaw to everyone before a fix exists.
- **Include:** a description of the issue, the affected version or commit,
  steps to reproduce (or a minimal proof of concept), the impact you
  believe it has, and any suggested fix. Logs, screenshots and packet
  captures are welcome — please redact credentials and private keys first.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release on `main` | Yes |
| Older releases | Upgrade to latest |

## What happens next

- We aim to acknowledge a report within 3 business days and to give a
  first assessment (confirmed / not a vulnerability / needs more
  information) within 10 business days.
- If confirmed, we will work on a fix, prepare a release, and coordinate
  a disclosure date with you before anything is published.
- We ask reporters not to disclose the issue publicly until a fix is
  available or until 90 days after the report, whichever comes first,
  unless we agree a different timeline together.

## Scope

In scope: the EluvixOS appliance operating system and Axonwall firewall
(daemon, controller, console, satellite, web console, updater, ISO/Debian
packaging) and this repository's CI and release pipeline. Out of scope:
third-party services EluvixOS talks to, and vulnerabilities that require
physical access to a device you already own (please still tell us — we
want to know, even if it is out of scope).

## Safe harbor

We will not take legal action against anyone who reports a vulnerability
in good faith, follows this policy, does not access, modify or delete data
belonging to others, and does not disrupt EluvixOS or Axonwall services or
users while investigating.

## Verifying container images and Helm charts

Release images (`ghcr.io/axonwall/axonwalld`, `axonwall-ui`,
`axonwall-controller`) and OCI Helm charts
(`ghcr.io/axonwall/charts/*`) are signed keylessly with cosign in
GitHub Actions and carry SBOM/provenance attestations. Signing is
only a control if you verify before deploying — pin the digest you
verified, never deploy a bare tag:

```sh
scripts/verify-container-images.sh v0.23.5
```

The script verifies each image/chart signature against the
`containers.yml` workflow identity for the release tag (or `main`
for dispatch builds) and prints the `repository:tag@sha256:...`
references to pin in Helm values / manifests. For cluster-side
enforcement, pair this with an admission policy (e.g. Kyverno or
Sigstore policy-controller) requiring the same certificate identity;
that policy is operator-installed and not shipped by the charts.
