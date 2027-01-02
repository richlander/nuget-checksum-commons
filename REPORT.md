# Proof-of-concept report

The commons was rebuilt in the format of the specification in
`richlander/nuget-specs`, `nuget-package-checksum-commons.md`, updated
January 1, 2027. A package version is now named by one package key, the
SHA-512 of its ID and version, so the version is no longer in clear text. The
year indexes and the root's links are gone. Instead, the last two lines of
each day file are its spine lines, the SHA3-512 and SHA-512 of the day
before's spine lines and this day's lines, starting from `genesis.txt`, which
holds the hashes of the origin `log.tegun.org`. A root is the contract line, a
date and the newest day's spine lines. The files moved from `checksums/` to
the top of the repository. The exclusions file is gone: a package whose
`files.sum` can't be made has four lines ending in `files.sum none`, and a
package that fails signature verification keeps its lines, with the failure
in `reports/signature-failures.tsv`. The package set is unchanged, apart from
two versions added by the daily run. History was replaced by one first root
dated 2027-01-01 over 5,839 day files and 4,779 package versions. Every
package version in the old commons has the same size and four digests in the
new one.

## Repository and environment

- `richlander/nuget-checksum-commons` is a public GitHub repository using
  Git's SHA-256 object format.
- Built and verified with .NET SDK `11.0.101` and OpenSSL `3.5.5`. CI runs on
  the .NET 10 SDK. Where the platform lacks SHA3-512 (macOS), the C# tools use
  BouncyCastle's implementation.
- Roots are signed with ML-DSA-87, SLH-DSA-SHAKE-256s and RSA-3072/SHA-384,
  using test keys whose private halves are in the repository so the daily
  workflow can sign.
- The data is one commit: `genesis.txt`, 5,839 day files from 2011-01-07
  through 2027-01-01, and the first root, dated 2027-01-01. It passes the C#
  verifier, the independent Python verifier and history verification.
- All 61 tests pass, and the .NET formatter check passes. See
  [Tests](#tests).

## The package set

The set is the tip version of each of the 1,200 pinned packages, and the
dependencies of those versions at the inclusive lower bound of each range,
across every dependency group, repeated until nothing new was added. The set
only grows: versions selected on an earlier day stay.

- Resolved through 2027-01-01, the closure has 4,763 versions. 16 more are
  kept from earlier days, when an older tip needed them. In all: 4,779
  versions of 1,906 IDs.
- The old commons had 4,777 of these. The daily run on 2027-01-01 added two
  new tips: `nuglify` 1.24.4 and `nunit.analyzers` 4.17.0.
- Resolved through 2026-12-30, the closure took 7 rounds. No range lacked an
  inclusive lower bound. Four lower bounds do not exist on nuget.org, named
  by five dependencies in five packages: `jquery` 1.14.1,
  `microsoft.windowsappsdk.interactiveexperiences` 2.1.8,
  `system.componentmodel.typeconverter` 4.0.1 and `validation` 2.0.6. They
  have no lines.
- All 4,779 archives were in the local cache. Nothing was downloaded for the
  rebuild.
- No package in the set failed NuGet signature verification, so
  `reports/signature-failures.tsv` has only its header. No package has
  `files.sum none`. The 10 `microsoft.extensions.*` 3.1.0 packages that the
  old genesis excluded have five lines each, on their publish day,
  2019-12-03.

## Cross-checks

- **The same facts.** For each of the 4,777 package versions in the old
  commons, the new commons has the same size, package SHA-512, package
  SHA3-512, `files.sum` SHA-512 and `files.sum` SHA3-512. None differ.
- **The chain with a hash tool alone.** For every day, `(tail -n 2 <day
  before>; head -n -2 <day>)` piped through `sha512sum`, and through
  `openssl dgst -sha3-512 -r`, equals that day's spine lines, from
  `genesis.txt` to 2027-01-01. The genesis `sha512` spine line is
  `printf %s log.tegun.org | sha512sum`. `root.txt` holds the last day's spine
  lines. The README's walkthrough runs this loop in 23 seconds.
- **Substitution test.** `commons compare-sum` took the commons lines for
  each package that is also in `csharp-example/packages.sum` in
  `richlander/checksum-exploration`, replaced `sha512:<package key>` with
  `id version`, and compared them with the `packages.sum` lines. All four
  packages are equal on the `size`, `sha512` and `files.sum` `sha512` lines:
  `newtonsoft.json` 13.0.3, `system.io.pipelines` 9.0.1,
  `system.text.encodings.web` 9.0.1 and `system.text.json` 9.0.1.
- **Independent verifier.** `tools/verify.py --package` rebuilt `files.sum`
  from all 4,779 archives with Python's `zipfile`, sharing no code with the C#
  tools, computed each package key, and matched all five lines of every
  package.
- **Restore test.** `tools/validate-latest` passed for all 1,200 pinned
  packages. It checked the chain from `genesis.txt` to the root on its own,
  resolved each tip's closure, downloaded 4,763 versions, computed each
  `files.sum` with its own code, and found all five lines by package key. The
  four missing lower bounds are reported without failing a package. See
  [`reports/validate-latest.md`](reports/validate-latest.md).

## Size

| | Old format | New format |
| --- | ---: | ---: |
| Package versions | 4,777 | 4,779 |
| Package lines, bytes per version | 1,294.2 | 1,259.9 |
| Day files, bytes | 6,316,852 | 7,825,164 |
| Day files, xz -9 | 1,520,492 | 2,477,720 |
| Day files, gzip -9 | 1,954,021 | 2,854,550 |

- **Per version.** A package version takes 1,259.9 bytes: five lines, each
  with the 136-byte target `sha512:<package key>`. The specification
  estimated about 1,250. The old lines were 34 bytes longer per version
  because each carried the version in clear text after the hashed ID.
- **The day files.** 7,825,164 bytes: 6,020,913 of package lines, 1,669,954
  of spine lines (286 bytes a day), and 134,297 of contract lines. For this
  set the spine lines are more than a quarter of the bytes, because most of
  the 5,839 days have few or no packages. At the registry's scale they would
  be a small part.
- **Compression of the repeated key.** The package lines alone compress to
  1,675,920 bytes with `xz -9`, 351 bytes per version. The digests, sizes and
  one binary copy of each key are about 324 bytes per version, so the four
  repeated copies of the key cost almost nothing after compression. The new
  format compresses less well than the old one overall, for two reasons. The
  old hashed ID was the same for every version of a package, and the
  versions were short and repetitive text. The package key is different for
  every version. And the spine lines are hashes, which don't compress.
- **The repository as cloned** is given under [Repository size](#repository-size).

## `files.sum` in published packages

The build generates a `files.sum` for every package in order to hash it.
`commons measure` regenerated all of them from the archives, checked each
against the recorded digests (no mismatches), and measured them. These are
packages as published on nuget.org, with every entry listed as it is in the
archive, including the signature file and the packaging files.

| `files.sum` | Bytes |
| --- | ---: |
| Smallest | 2,368 |
| Median | 8,600 |
| Largest | 556,040 |
| Total for 4,779 packages | 66,409,375 |

| Files per package | |
| --- | ---: |
| Median | 17 |
| Largest | 894 |
| Total | 123,535 |

A client that extracts a package today does not keep the archive's names
unchanged. These counts show how often that matters:

- 4,722 of 4,779 packages (98.8%) have a nuspec file name that is not lower
  case.
- 212 packages have percent-escaped entry names, 812 files in all.
- 14,298 files are packaging files (`[Content_Types].xml`, `_rels/.rels` and
  `package/services/metadata/core-properties/*.psmdcp`), about three per
  package. Every package also has its signature file, `.signature.p7s`.

## Tests

`dotnet test tests/Commons.Tests` runs 61 tests. The main ones build a small
commons with the real tools, from small real archives with a mixed-case
nuspec, packaging files, a directory entry, a space and a non-ASCII name. The
small commons has an empty day, a year boundary, a version filed late, a
package that failed signature verification, and a package that lists one
name twice with different bytes, so it has `files.sum none`.

- Both verifiers accept the untouched commons. The failed package has its
  lines and a row in the signature report.
- The chain checks with `tail`, `head` and `sha512sum` alone, for every day
  from `genesis.txt`.
- Both verifiers reject seven kinds of tampering: a flipped byte, a dropped
  package, reordered packages, a validly signed root with the day before's
  spine lines, a missing signature, a stale `root.txt`, and a genesis made
  from another origin.
- Both verifiers reject each break of the one valid form, with the spine
  lines recomputed and the root re-signed so that only the rule is broken: a
  byte order mark, CR line endings, no final LF, an extra final LF, invalid
  UTF-8, a double, leading or trailing space, upper-case hex, a short digest,
  a size with a leading zero or a sign, a blank line, a comment line, a
  duplicate package, keys out of order, packages out of order, a first line
  with a field after the contract name (in a day file and in a root), a
  package with three lines, a `none` line beside a digest line, `none` on the
  package target, a version in clear text, a missing spine line, spine lines
  in the wrong order, and spine lines made without the contract line.
- The Python verifier rebuilds every fixture `files.sum` from its archive.
- History verification accepts a first-root commit followed by a daily
  commit.
- The closure takes tips, follows exact lower bounds, and reports a missing
  lower bound and a range with no inclusive lower bound.
- The `files.sum` generator sorts by bytes, lists a name repeated with
  identical bytes once, and rejects a name repeated with different bytes and
  names that differ only by ASCII case.
- The package key and the genesis spine match the vectors in `FORMAT.md`.

## What the package key takes away

One key over the ID and version is what the specification chose, and it is
what was built. A reader loses three things.

- **Listing the versions of a package.** The old lines shared a hashed ID
  across versions, so a search for it listed every version of a package that
  the commons held, with its day. Now a reader needs the version to compute
  the key. `commons find` takes an ID and a version, and no longer an ID
  alone.
- **Searching by ID.** A reader who knows only a name learns nothing. To check
  a lock file that lists versions this is no loss, but to ask "what does the
  commons hold for this package" it is.
- **Seeing a version's text.** The old lines let a reader see prerelease labels
  and spot an unusual version. Now nothing about the version is visible.

What the reader keeps: looking up a known version, checking bytes by digest
(a digest search needs no key), and checking the chain.

## Gaps in the specification

These were unclear while building. Each says what this build did.

- **What a failed download is.** The specification says nothing is left out,
  and that versions with no bytes have no lines. A version whose download
  fails, or whose bytes don't match the catalog, is neither. This build gives
  it no lines and tries again on the next run. If its day is published first,
  its lines go in a later day. A version that never yields bytes never has
  lines, and nothing records that. The specification could say whether such a
  version needs a line of its own, like `files.sum none`.
- **The signature report.** The specification asks for a report outside the
  chain. This build writes `reports/signature-failures.tsv`, one row per
  package key, append-only, with the day it was checked, its day file and the
  NuGet codes. The specification doesn't say where the report lives, whether
  it is signed, or whether a later check that passes is recorded.
- **Files that aren't the commons.** The specification's layout puts the data
  at the top of the repository. The repository also holds tools, keys, docs,
  `inputs/` and `reports/`. Nothing says which top-level names are reserved
  for data. This build treats four-digit year directories, `roots/`,
  `genesis.txt` and `root.txt` as data.
- **Searching for a key.** A `grep` for `sha512:<package key>` also matches
  the `/files.sum` lines, which is what a reader wants. A search should still
  end the key with a space or `/` to be exact. With a 128-character hash this
  is cosmetic, unlike the old clear-text version, where `13.0.3` matched
  `13.0.3-beta1`.
- **The first root.** The specification loads the archive before the first
  root, and says history is never rewritten from the first root signed with
  real keys. It doesn't say whether there are roots for the backfilled days.
  This build has none: the first root covers every day through its date.
- **A set that only grows.** The specification names the set as the newest
  version of each of the 1,200 packages and every package under them. A day
  later the newest versions change. This build keeps every version it has
  selected, so the set is the union over days. The daily workflow on GitHub
  has no plaintext list of earlier selections, so it can't union. Versions
  already recorded stay recorded either way, but `inputs/package-versions.tsv`
  can lose rows in CI. The specification could say whether the set is a
  snapshot or a union.
- **`genesis.txt` is written once, but the origin is open.** The genesis
  value depends on the origin. This build uses `log.tegun.org`. For the real
  commons the origin has to be settled before `genesis.txt` is written, since
  every spine hash depends on it.
- **Duplicate package keys across days.** The specification makes a second
  set of lines for one key a hard error. Both verifiers reject a key that
  appears twice in a day or in two days. It doesn't say what the builder does
  if it meets one, for example after a late version is recorded twice. This
  build records a key once and skips it afterward.

## `PROPOSALS.md`

All five entries in `PROPOSALS.md` describe the old format. The root
checkpoint entry adds a link row to the root, which now has no links. The
discrepancies entry is shaped like `exclusions.txt`, which is gone, and uses
the combined hash. The daily prefix list and the deletions entry are linked
from the root, and the deletions entry uses the hashed ID and clear version.
The late admission entry refers to `exclusions.txt`. They were left
unchanged.

## Repository size

A fresh clone of `main` (`git clone --no-local --single-branch`) measures:

| | Bytes |
| --- | ---: |
| Git pack | 4,256,768 |
| `.git` directory | 4,875,356 |
| Working tree, without `.git` | 9,042,901 |
| Day files in the pack | 3,203,495 |
| Trees in the pack | 215,952 |

Git compresses each day file on its own with zlib, so the day files take
3.2 MB in the pack, against 7.8 MB as files and 2.5 MB as one `xz` stream.
The working tree also holds the tools, the tests, the keys and the inputs.
