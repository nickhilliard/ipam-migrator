# Changelog

All notable changes to ipam-migrator are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This file is generated from the git history with [git-cliff](https://git-cliff.org/):
don't edit it by hand, see `cliff.toml`.

## [Unreleased]

### Added

- Add pytest test framework skeleton
- Add unit tests
- Add CA bundle and client certificate options
- Add request timeouts, and reuse connections
- Add a changelog generated with git-cliff

### Changed

- **Breaking:** Replace the endpoint arguments with long options (see the README)

### Removed

- Don't support reading from NetBox

### Fixed

- netbox: match existing objects on VRF and VLAN group
- Handle VRFs without a route distinguisher
- Keep the prefix length of IP addresses
- Put IP addresses in the VRF of their subnet
- Don't abort a migration on a missing reference
- Read all pages of NetBox list responses
- Exit with a non-zero status on failure
- Fix --log with a file in the current directory
- Renew the phpIPAM token when phpIPAM rejects it
- Read phpIPAM's section strict mode correctly
- Handle phpIPAM installs without VRFs or VLANs
- Don't stop a migration on an object NetBox rejects

## [0.1.0] - 2026-11-30

First release packaged with `pyproject.toml`. Changes before it (2017-2025)
aren't listed here: see the git history.

[Unreleased]: https://github.com/nickhilliard/ipam-migrator/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nickhilliard/ipam-migrator/releases/tag/v0.1.0
