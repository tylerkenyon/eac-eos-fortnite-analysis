# Artifact index

- [Numbered inventory and derivation checks](docs/chapters/00_Sample_Inventory_and_Lineage.md) presents the ten-PE and archive comparison. [PE measurements](docs/chapters/pe-measurements.json) records the fresh read-only pass.
- [Collection and lineage](docs/13-artifact-analysis/README.md) maps the local directories to component roles.
- [Baseline SHA-256 manifest](docs/13-artifact-analysis/baseline-sha256.tsv) lists 2,376 root-relative files, byte sizes and hashes.
- [PE observations](docs/13-artifact-analysis/pe-observations.md) records versions, architecture, imports, exports and certificate metadata.
- [Version history](docs/12-version-history/README.md) distinguishes compile-time header fields, fixed versions and observed sessions.
- [Historical inventory](docs/00_Sample_Inventory.md) records original collection locations and sample intent.
- [Comparative methodology](docs/13-artifact-analysis/comparative-methodology.md) describes the local BattlEye comparison.

The baseline includes ignored local artifacts and tools. A tracked-only checkout can use the register and manifest to identify which inputs are unavailable. The original root README entry in the manifest corresponds to the byte-identical [archived snapshot](docs/13-artifact-analysis/original-root-readme.txt).
