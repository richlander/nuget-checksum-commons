# Open decisions and conservative readings

- Production signer algorithms, key owners, key formats, and public-key
  announcements are not chosen. This proof of concept uses the
  ML-DSA-87, SLH-DSA-SHAKE-256s, and RSA-3072 algorithms with disposable test
  keys, clearly labelled non-authoritative. The private test keys are in the
  repository (`keys/test-private/`) so the daily workflow can sign; the
  signatures demonstrate the mechanism and promise nothing.
- The package set is the tip version of each pinned ID and the transitive
  dependencies of those versions, each at the inclusive lower bound of its
  range. No claim is made that this sample is the whole registry. A lower
  bound is taken exactly, whether listed or not, since that is the version a
  `dependencies.sum` names. NuGet restore picks the same version when it
  exists. When it does not exist, restore picks the next higher version and
  the commons has no lines for it. Four such lower bounds were found in the
  current set, named by five dependencies in five packages. They are reported
  by `commons select` and by the restore test, and left out.
- A range with no inclusive lower bound has no version a `dependencies.sum`
  could name. The current set has none. If one appears, it is reported and
  not followed.
- A version first seen after its publish day was published, such as an old
  dependency that a new pinned release needs or a package whose validation
  crossed midnight UTC, is filed in the first day published after that
  (`FORMAT.md`). A version's day is therefore "present by", not always
  "published on". Whether to carry the original publish date somewhere is
  open.
- nuget.org catalog `created` is used as the historical UTC date. It is an
  account of NuGet's database, not independent evidence of the original date.
- A catalog entry with no positive `packageSize` is treated as a version with
  no available bytes and has no lines.
- `dotnet nuget verify --all` is the package signature policy: repository
  signatures must validate, as must author signatures where present. A
  package that fails keeps its lines, because its size and digests are facts
  about its bytes whatever the result. The failure is written to
  `reports/signature-failures.tsv` with the day it was checked, its day file,
  its package key and the NuGet codes. The report is outside the chain and
  unsigned. The result depends on the verifying machine's trust store, its
  network and the date. Whether such a result is worth recording, and where,
  is open in the specification.
- A download that fails, or does not match the catalog's size and SHA-512,
  gives no bytes, so the version has no lines yet and is tried again on the
  next run. The specification says nothing is left out. If a version's day
  is published before the builder gets its bytes, its lines go in a later
  day, as for any late version. A version that never yields bytes never has
  lines, and nothing in the commons says so.
- The daily run finds new versions by recomputing the package set from the
  registrations of the pinned IDs and every ID in the closure, not by
  following a catalog cursor. That is about 1,900 registration reads a day, which is fine for this slice
  and would not scale to the whole registry.
- A version that the daily run sees but that has no package bytes yet is
  read again every day until it has bytes or disappears.
- Signature files use OpenSSL raw detached output; RSA-3072 uses SHA-384.
  Production interoperable signature-file conventions remain open.
- Publication runs at 06:00 UTC; a missed run is caught up by the next, one
  commit per day. GitHub/partner hosting limits,
  production SHA3-512 commons placement, and legal review remain open.
- The format follows the specification in `richlander/nuget-specs`,
  `nuget-package-checksum-commons.md`, updated January 1, 2027. It differs
  from the original `SPEC.md`: files are at the top of the repository, a
  package is named by one package key over its ID and version, the day files
  are chained by spine lines rather than year indexes and root links, the
  chain starts from `genesis.txt`, and there is no exclusions file.
- The package key hides the version as well as the ID. A reader who knows a
  name and a version can find the lines. A reader can't list the versions of
  a package, and can't search by ID. `commons find` needs both.
- An archive can list the same file name more than once. Ten packages in the
  set, all `microsoft.extensions.*` 3.1.0, list `packageIcon.png` twice with
  identical bytes, and NuGet accepts them. Entries whose names decode to the
  same string and whose bytes are identical are one file, listed once in
  `files.sum`. Entries with the same name and different bytes, or names that
  differ only by ASCII case, mean a `files.sum` can't be made. Such a package
  has four lines, ending in `files.sum none`. No package in the set has one.
- A ZIP entry name without the UTF-8 flag has no defined encoding. Both
  generators require such names to be ASCII, and reject the package
  otherwise. No package in the set has one.
- There is one genesis, before the first backfilled day, and the first root
  covers the whole backfill. There are no roots for the days before it. Per-day
  roots signed today would witness nothing about the past, and they cost about
  34 KB of signatures each.
- The origin in `genesis.txt` is `log.tegun.org`. The origin of the real log
  is open in the specification. It becomes permanent in the genesis value.
- Unicode case mapping for package IDs is pinned in `FORMAT.md`. Whether
  nuget.org accepts any non-ASCII IDs has not been checked; the sample has none.
- The spec says history is never rewritten. This proof of concept was
  force-pushed while the format settled, most recently to move to the
  package key and spine lines. History before the first root dated
  2027-01-01 was replaced. From that root on, history is append-only: the
  daily workflow pushes fast-forward commits, and clones stay current with
  `git pull`. Once real keys sign, a day file can't change, so a version
  found after its day is published goes in a later day.
- Requirement for the future daily builder: it must fetch like an ordinary
  anonymous client, using public endpoints, no credentials, and an ordinary
  user agent, so that what it records is what any client would be served. If
  a package's lines ever disagree with a transparency log, it publishes the
  lines anyway and records the discrepancy. It never adjusts a line to
  match.
