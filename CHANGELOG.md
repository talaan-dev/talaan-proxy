# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- crates.io metadata: homepage and categories; the README's install line says the minor version, so it can't go
  stale.

## [0.4.0] - 2026-11-30

### Added
- PROXY protocol v1 and v2 (TCP4/TCP6, LOCAL, UNKNOWN, TLVs skipped) from trusted peers only;
  required from them; reads exactly the header; timeout and length caps.
- `axum` feature: a `Listener` for the HTTP port that reads headers off the accept path.
- `Cidr` address ranges.
