# Limitations

- Five small cases, mostly built on requests/urllib3/certifi/idna/flask. No generalisation claim.
- Reference for detection is a second tool, not independent ground truth.
- Functional oracle for remediation is a smoke test per case; c03 has none, so its outcome is `not_verifiable`.
- OSV only. No SBOM output, no OSV-Scanner or Dependabot comparison.
- Static import scan only. A package that is not imported may still be reachable through plugins or dynamic loading, so absence is scored as unknown.
- Target version choice uses advisory "fixed" events and the resolver; it does not check upstream changelogs for breaking changes.
- Poetry/uv/pdm lockfiles and VCS requirements are not parsed.
- Weights are untuned defaults. Literature review and novelty check have not been done.
