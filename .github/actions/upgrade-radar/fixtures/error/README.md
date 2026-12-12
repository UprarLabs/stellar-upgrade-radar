# Error fixture

A malformed `package-lock.json` next to a manifest that consults it:
the scan must exit 2 (typed companion error), never clean. Used by the
self-check workflow's exit-2 job. Kept outside `tests/fixtures/` so the
CI smoke scan of that tree still exits 1.
