# Rules

Every finding has a permanent rule id and a finding code. Both appear in the text and JSON output, and
`--allow` accepts either. Ids are never renumbered, reused or removed: see the
[compatibility policy](../COMPATIBILITY.md). `advisoryguard rules` prints this list, and
`advisoryguard rules <id or code>` prints one rule.

This page and the rule pages are generated from `src/core/rules.ts` by `npm run docs:rules`; a test fails if
they differ.

## Reading the input (AG0xx)

| Id | Code | Level | Summary |
| --- | --- | --- | --- |
| [AG001](AG001.md) | `empty-file` | error | The file is empty. |
| [AG002](AG002.md) | `invalid-json` | error | The file is not valid JSON. |
| [AG003](AG003.md) | `not-an-object` | error | The top-level JSON value is not an object. |
| [AG004](AG004.md) | `too-deep` | error | The JSON is nested deeper than 256 levels. |
| [AG005](AG005.md) | `duplicate-key` | error | A key appears twice in one JSON object. |
| [AG006](AG006.md) | `not-osv-format` | error | The file is a GitHub REST or GraphQL advisory object, not an OSV record. |
| [AG007](AG007.md) | `invalid-yaml` | error | A .yaml or .yml file is not valid YAML, or uses YAML that has no JSON equivalent. |
| [AG008](AG008.md) | `yaml-implicit-type` | warning | An unquoted YAML value or key was read as a number, boolean or null that is spelled differently. |

## Validating one record (AG1xx)

| Id | Code | Level | Summary |
| --- | --- | --- | --- |
| [AG101](AG101.md) | `invalid-schema-version` | error | schema_version is not a semantic version. |
| [AG102](AG102.md) | `unsupported-schema-version` | error | schema_version names an OSV major version other than 1. |
| [AG103](AG103.md) | `newer-schema-version` | warning | schema_version is newer than the bundled OSV schema. |
| [AG110](AG110.md) | `missing-required-field` | error | A field the OSV schema requires is missing. |
| [AG111](AG111.md) | `invalid-type` | error | A field has the wrong JSON type. |
| [AG112](AG112.md) | `invalid-value` | error | A field has a value the OSV schema does not allow. |
| [AG113](AG113.md) | `empty-array` | error | An array that must have at least one item is empty. |
| [AG114](AG114.md) | `schema-violation` | error | The record breaks the OSV schema in a way no more specific rule describes. |
| [AG115](AG115.md) | `unknown-top-level-field` | error | A top-level field is not part of the OSV schema. |
| [AG116](AG116.md) | `invalid-id-prefix` | error | The id does not start with a database prefix registered in the OSV schema. |
| [AG117](AG117.md) | `invalid-identifier-characters` | error | An identifier contains characters the OSV schema does not permit. |
| [AG118](AG118.md) | `unknown-ecosystem` | error | The package ecosystem is not one the OSV schema lists. |
| [AG119](AG119.md) | `invalid-event` | error | A range event is malformed. |
| [AG120](AG120.md) | `range-missing-introduced` | error | A range has no "introduced" event. |
| [AG121](AG121.md) | `range-fixed-and-last-affected` | error | A range has both "fixed" and "last_affected" events. |
| [AG122](AG122.md) | `git-range-missing-repo` | error | A GIT range has no "repo". |
| [AG123](AG123.md) | `invalid-git-commit` | error | A GIT range event is not a full commit hash. |
| [AG124](AG124.md) | `severity-at-both-levels` | error | affected[].severity is set although the record has a top-level severity. |
| [AG125](AG125.md) | `invalid-cvss-vector` | error | A CVSS vector is not valid for its type. |
| [AG126](AG126.md) | `invalid-timestamp` | error | A timestamp is not an RFC 3339 UTC time, or not a real date. |
| [AG140](AG140.md) | `invalid-ghsa-id` | warning | A GHSA id does not have the GHSA-xxxx-xxxx-xxxx form. |
| [AG141](AG141.md) | `withdrawn-before-published` | warning | withdrawn is earlier than published. |
| [AG142](AG142.md) | `duplicate-entry` | warning | A list repeats the same value. |
| [AG143](AG143.md) | `alias-is-id` | warning | aliases contains the record's own id. |
| [AG144](AG144.md) | `duplicate-severity-type` | warning | A severity list has more than one entry of the same type. |
| [AG145](AG145.md) | `affected-no-package` | warning | An affected entry has no package. |
| [AG146](AG146.md) | `affected-no-versions` | warning | An affected entry lists neither ranges nor versions. |
| [AG147](AG147.md) | `empty-value` | warning | A range event has an empty value. |
| [AG148](AG148.md) | `non-semver-version` | warning | A version in a SEMVER range is not a semantic version. |
| [AG149](AG149.md) | `version-leading-zero` | warning | A version in an npm package or SEMVER range has a leading zero. |
| [AG150](AG150.md) | `invalid-url` | warning | A reference URL is not an absolute URL. |
| [AG151](AG151.md) | `unsafe-url-scheme` | warning | A reference URL uses the javascript:, vbscript: or data: scheme. |
| [AG152](AG152.md) | `duplicate-reference` | warning | The same reference URL is listed more than once. |
| [AG153](AG153.md) | `invalid-cwe-id` | error | A database_specific.cwe_ids entry is not a CWE id. |
| [AG154](AG154.md) | `invalid-github-severity` | warning | database_specific.severity on a GHSA record is not one of GitHub's labels. |
| [AG160](AG160.md) | `no-severity` | warning | The record has no CVSS severity. |
| [AG161](AG161.md) | `no-affected` | warning | The record lists no affected packages. |
| [AG162](AG162.md) | `no-references` | warning | The record lists no references. |

## Comparing two versions of a record (AG2xx)

| Id | Code | Level | Summary |
| --- | --- | --- | --- |
| [AG201](AG201.md) | `id-changed` | review | The advisory id changed. |
| [AG202](AG202.md) | `modified-removed` | review | The modified timestamp was removed. |
| [AG203](AG203.md) | `modified-regressed` | review | The modified timestamp moved backwards. |
| [AG204](AG204.md) | `modified-updated` | info | The modified timestamp moved forward. |
| [AG205](AG205.md) | `published-added` | info | A missing published date was set. |
| [AG206](AG206.md) | `published-changed` | review | The published date changed or was removed. |
| [AG207](AG207.md) | `advisory-withdrawn` | review | The advisory is now marked as withdrawn. |
| [AG208](AG208.md) | `withdrawal-reverted` | review | The withdrawn marker was removed. |
| [AG209](AG209.md) | `withdrawn-changed` | info | The date of an existing withdrawal changed. |
| [AG210](AG210.md) | `severity-removed` | review | A CVSS entry was removed. |
| [AG211](AG211.md) | `severity-changed` | review | A CVSS vector changed. |
| [AG212](AG212.md) | `severity-added` | info | A CVSS entry was added. |
| [AG213](AG213.md) | `github-severity-removed` | review | GitHub's severity label was removed. |
| [AG214](AG214.md) | `github-severity-changed` | review | GitHub's severity label changed. |
| [AG215](AG215.md) | `github-severity-added` | info | GitHub's severity label was set. |
| [AG220](AG220.md) | `package-removed` | review | An affected package, or the package of an affected entry, was removed. |
| [AG221](AG221.md) | `package-added` | review | An affected package was added. |
| [AG222](AG222.md) | `package-renamed` | review | A package name changed. |
| [AG223](AG223.md) | `package-ecosystem-changed` | review | A package's ecosystem changed. |
| [AG224](AG224.md) | `package-purl-changed` | review | A package's purl was added, removed or changed. |
| [AG225](AG225.md) | `range-removed` | review | A whole version range was removed. |
| [AG226](AG226.md) | `range-added` | review | A version range was added. |
| [AG227](AG227.md) | `range-event-removed` | review | An event was removed from a range. |
| [AG228](AG228.md) | `range-event-added` | review | An event was added to a range. |
| [AG229](AG229.md) | `range-event-changed` | review | A range event's value changed. |
| [AG230](AG230.md) | `range-bound-converted` | review | last_affected was replaced by fixed, or the reverse. |
| [AG231](AG231.md) | `known-range-converted` | review | database_specific.last_known_affected_version_range was replaced by a range end. |
| [AG232](AG232.md) | `known-range-removed` | review | database_specific.last_known_affected_version_range was removed while the ranges still end. |
| [AG233](AG233.md) | `version-spelling-changed` | review | A range event changed only in leading zeros. |
| [AG234](AG234.md) | `versions-removed` | review | Explicitly listed affected versions were removed. |
| [AG235](AG235.md) | `versions-added` | review | Explicitly listed affected versions were added. |
| [AG236](AG236.md) | `sibling-package-unchanged` | review | A range end changed for one package but not for another that had the same version data. |
| [AG239](AG239.md) | `reference-url-corrected` | info | A reference URL was corrected to another spelling of the same address. |
| [AG240](AG240.md) | `reference-removed` | review | A reference was removed. |
| [AG241](AG241.md) | `reference-added` | info | A reference was added. |
| [AG242](AG242.md) | `reference-type-changed` | info | A reference's type changed. |
| [AG243](AG243.md) | `alias-removed` | review | An alias was removed. |
| [AG244](AG244.md) | `alias-added` | info | An alias was added. |
| [AG245](AG245.md) | `related-removed` | review | A related id was removed. |
| [AG246](AG246.md) | `related-added` | info | A related id was added. |
| [AG247](AG247.md) | `upstream-removed` | review | An upstream id was removed. |
| [AG248](AG248.md) | `upstream-added` | info | An upstream id was added. |
| [AG249](AG249.md) | `cwe-removed` | review | A CWE id was removed from database_specific.cwe_ids. |
| [AG250](AG250.md) | `cwe-added` | info | A CWE id was added. |
| [AG255](AG255.md) | `summary-removed` | review | The summary was removed or emptied. |
| [AG256](AG256.md) | `summary-added` | info | A summary was added. |
| [AG257](AG257.md) | `summary-changed` | info | The summary wording changed. |
| [AG258](AG258.md) | `details-removed` | review | The details text was removed or emptied. |
| [AG259](AG259.md) | `details-added` | info | Details text was added. |
| [AG260](AG260.md) | `details-changed` | info | The details wording changed. |
| [AG261](AG261.md) | `details-shortened` | review | The details text lost more than half of its length. |
| [AG270](AG270.md) | `field-removed` | review | A field with no dedicated rule was removed. |
| [AG271](AG271.md) | `field-added` | info | A field with no dedicated rule was added. |
| [AG272](AG272.md) | `field-changed` | info, review | A field with no dedicated rule changed value. |
| [AG273](AG273.md) | `list-item-removed` | review | An item was removed from a list with no dedicated rule. |
| [AG274](AG274.md) | `list-item-added` | info | An item was added to a list with no dedicated rule. |
| [AG275](AG275.md) | `pairing-limit` | review | A list was too long to match its items within the work limit. |

## Comparing sets of files (AG3xx)

| Id | Code | Level | Summary |
| --- | --- | --- | --- |
| [AG301](AG301.md) | `advisory-file-deleted` | review | An advisory file was deleted. |
| [AG302](AG302.md) | `advisory-file-added` | info | A new advisory file was added. |
| [AG303](AG303.md) | `advisory-file-moved` | info | An advisory file moved to another path. |
