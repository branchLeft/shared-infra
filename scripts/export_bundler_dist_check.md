# export_bundler_dist_check.py

Rebuilds of the export-bundler `dist/` at its pinned ghost-platform commit must match the copy the
`export_bundler` role vendors, byte for byte. `.github/workflows/export-bundler-dist.yml` runs this.

- `pin <defaults/main.yml>` prints `export_bundler_source_sha`.
- `compare <rebuilt> <vendored>` exits 1 on any missing, extra or byte-different file, and on an empty rebuild.

Tests: `python3 -m unittest discover -s scripts -p 'test_export_bundler_dist_check.py'`.
