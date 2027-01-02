# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- Fixed an internal-address blocklist bypass: `http://2130706433`, `http://0x7f.1`,
  `http://0177.0.0.1`, and `http://127.1` all open 127.0.0.1 in a browser and were accepted.
- Links to the shared range `100.64.0.0/10` are refused. It holds Alibaba Cloud's metadata
  service at `100.100.100.200`, which was accepted. So are old IPv6 site-local addresses.
- Names ending in `.internal`, `.local`, and `.home.arpa` are refused. Only one of them,
  `metadata.google.internal`, used to be.
- URLs containing a backslash are refused. `http://localhost\@example.com` was checked as
  `example.com` and opens `localhost` in a browser.
- URLs with a username or password are refused. `https://bank.com@evil.example` is a common
  phishing trick, and real credentials in a link would be readable by anyone with its code.
- The rate limit counts an IPv6 /64 network as one client. Changing address inside it reset the count.
- Request bodies are limited to 32 KB. The URL limit was only checked after the whole body had
  been read and parsed.
- The Kubernetes Deployment runs v1.2.0. It was still on v1.0.0, which has no API keys and has
  the hostname bypass fixed in 1.1.0.
- The pod policy refuses `hostPath` volumes, which give a pod the files of the node it runs on.
- pip-audit checks every lock file. The CI tools' own file was left out and held a `filelock`
  with published CVEs, now upgraded.
- CI runs the ZAP scanner from an image pinned by digest. It followed the moving `stable` tag.
- The base image moves from Python 3.14.9 to 3.14.11, which fixes CVE-2026-115557 (critical).

### Fixed
- A URL with an unpaired surrogate (half of an emoji) caused a server error. The fuzzer was
  told to leave these out, so it could not find it; it no longer does.
- `HEAD` requests, which link checkers and chat previews send, no longer count as hits.
- The rate limiter forgets clients once their window is over. Its memory only ever grew.
- Every error is JSON. An unknown page, a wrong method, and a server error returned HTML.

## [1.2.0] - 2026-10-24

### Security
- Creating and deleting links now requires an API key. Only SHA-256 hashes of the
  keys are configured, keys are compared in constant time, failed attempts count
  toward the rate limit, and writes are refused when no keys are configured.

## [1.1.0] - 2026-10-23

### Security
- Fixed an internal-address blocklist bypass: Unicode look-alike hostnames such as
  `localhost。`, full-width `ｌｏｃａｌｈｏｓｔ`, and `169.254.169.254。` were accepted.
  Hostnames are now checked after IDNA normalization. Found by fuzzing.
- URLs containing control characters (newline, tab) are rejected. They broke the
  redirect for stored links.

### Fixed
- A JSON body that is not an object (for example `1` or `[]`) caused a server error.
- Unparseable hostnames and ports caused a server error or an unfollowable link.

### Added
- Atheris coverage-guided fuzzing of the link API, run for 5 minutes on every pull request.

### Changed
- License changed from MIT to Apache 2.0.

## [1.0.0] - 2026-10-23

### Added
- Kyverno admission policies: only images signed by this repository's publish workflow,
  with a signed SBOM and SLSA provenance, may run; hardened pods only; only the
  project's image in the app namespace.
- Admission tests in a real kind cluster on every pull request.
- Signed SPDX SBOM and SLSA build provenance for every published image, verified in CI.
- Grype SBOM vulnerability gate and an OWASP ZAP API scan of the running container.
- Hardened Kubernetes manifests checked with kube-linter.
- Release workflow that publishes signed images and a GitHub Release from version tags.

[Unreleased]: https://github.com/Abhirup-code/Secure-supply-chain/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/Abhirup-code/Secure-supply-chain/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Abhirup-code/Secure-supply-chain/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Abhirup-code/Secure-supply-chain/releases/tag/v1.0.0
