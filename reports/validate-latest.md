# Latest-version validation

A restore test for the commons: package bytes downloaded from nuget.org today are
checked against the published record. Produced by `tools/validate-latest`.

## Commons

- Root `2027-01-01`; ML-DSA-87, SLH-DSA-SHAKE-256s, and RSA-3072 signatures verified against `keys/test/`.
- 5,839 day files and 4,779 package versions verified along the chain from `genesis.txt` to the root (SHA-512 and SHA3-512 spine lines).

## Packages

For each pinned package, the latest version is the highest listed stable version, or the highest
listed prerelease when there is no stable one, created on or before the root date. Its dependency
closure is resolved from nuget.org: each declared dependency, in every dependency group, at the
inclusive lower bound of its range, repeated until nothing new is added. A package passes when its
latest version and every version in its closure is found in the commons.
A lower bound that is not on nuget.org is reported as `lower-bound-missing` and does not fail the package.

Each `.nupkg` is downloaded and hashed with SHA-512 and SHA3-512, and its `files.sum` is generated
from the archive by an implementation separate from the builder's. The package's lines are found by
package key in the day file for its catalog `created` date or a later one. The size, both package
digests and both `files.sum` digests must match, or `files.sum none` when no `files.sum` can be made.

| Pinned packages | Count |
| --- | ---: |
| pass | 1,200 |
| **total** | **1,200** |

| Distinct versions checked | Latest versions | Dependencies of pinned IDs | Dependencies of other IDs |
| --- | ---: | ---: | ---: |
| pass | 1,200 | 1,203 | 2,360 |
| lower-bound-missing | 0 | 2 | 2 |
| **total** | **1,200** | **1,205** | **2,362** |

- Downloaded and hashed 8,545,727,073 bytes (4,767 distinct versions).
- Closure sizes: median 85, largest 472 versions.
- Latest versions span 2012-10-26 through 2027-01-01.
- Run 2027-01-02 06:26 UTC in 6.8 minutes.

Package IDs are not listed here; per-package results are written to the ignored
`cache/validate-latest.json`.
