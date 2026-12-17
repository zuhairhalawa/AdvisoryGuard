# Third-party notices

AdvisoryGuard itself is MIT-licensed (see `LICENSE`). It redistributes the following
third-party material.

## OSV schema (Apache License 2.0)

- File: `vendor/osv-schema/schema.json`, **unmodified**
- Source: https://github.com/ossf/osv-schema, `validation/schema.json`, tag `v1.9.3`,
  commit `256a65fdbe5568298ccc66ebe785d8a411d4e96f`
- SHA-256: `4b5ab684f113172a8f3fc0e16a967d7e391ab0910a01e2413d6c3c922484a901`
- Copyright the OpenSSF OSV schema authors. Licensed under the Apache License, Version 2.0; a copy
  is included at `vendor/osv-schema/LICENSE`. The upstream repository did not carry a separate
  NOTICE file at that commit.
- Verify against upstream at any time with `npm run verify:schema` (needs network).

## Runtime dependencies

- [`ajv`](https://github.com/ajv-validator/ajv) (MIT) and its dependencies, and
  [`yaml`](https://github.com/eemeli/yaml) (ISC, no dependencies), are installed through npm and not bundled
  into this package.

## Test data (repository only, not part of the npm package)

- `test/fixtures/real/` contains unmodified records from the GitHub Advisory Database
  (https://github.com/github/advisory-database), licensed CC BY 4.0. See
  `test/fixtures/real/README.md`.
