# Package Checksum Commons

A proof of concept for a public record of which package bytes existed on
nuget.org, day by day. Each package version has five lines: its size, its
SHA-512 and SHA3-512 digests, and the SHA-512 and SHA3-512 digests of its
`files.sum`. A package is named by its package key, the SHA-512 of its ID and
version, so no name and no version appear in clear text. There is one file
per day, and the last two lines of each day file, its spine lines, hash the
day before's spine lines together with this day's lines. A root names the
newest day's spine lines and is signed with ML-DSA-87, SLH-DSA-SHAKE-256s and
RSA-3072. Every digest and every link is in both hash families, so if one
family or one signature scheme falls, the others still hold.

The lines use the shape of the checksum files in the
[NuGet Package Integrity Proposal](https://gist.github.com/richlander/0e3a0abdbff6d03faa5c96824a4024e4):
a target, one space, and a `key:value`. The commons hashes a list at every
step. A day file is a list of package facts, and its spine lines are a hash of
that list and the day before's spine lines. To check the chain, a reader puts
one day's last two lines in front of the next day's file and hashes it. There
are no proofs to learn. In the proposal's terms, the commons is the inner ring
at the scale of the registry.

This build follows the specification in the private `richlander/nuget-specs`
repository, `nuget-package-checksum-commons.md`, updated January 1, 2027.
[`FORMAT.md`](FORMAT.md) is the normative format for this repository.
[`SPEC.md`](SPEC.md) is the original proposal, kept for its history. Ideas not
yet in the format are in [`PROPOSALS.md`](PROPOSALS.md).

In this proof of concept the roots are signed with disposable test keys, and
the private halves are in the repository so that a scheduled workflow can
sign each day. The signatures show how the design works and are not a trust
anchor of any kind. The repository uses Git's SHA-256 object format, which
keeps Git's own history out of reach of SHA-1 collisions. The commons does not
depend on it.

## Scope

The commons covers a small slice of nuget.org:

- **The tip version of each of the 1,200 pinned packages.** These are the
  most downloaded packages on nuget.org. The tip is the latest listed stable
  version, or the latest listed prerelease when a package has no stable one.
- **The dependencies of those versions, transitively.** Each dependency is
  taken at the inclusive lower bound of its version range, across every
  dependency group in the nuspec. That is the version a `dependencies.sum`
  file names. The builder repeats this from every version it adds until
  nothing new is added.

The set only grows. When a new tip replaces an old one, the old tip and its
closure stay. The commons has 4,779 versions of 1,906 package IDs, from
2011-01-07 through 2027-01-01. A version that is not a tip and not in the
closure of a tip is not covered. That includes most older versions of the
pinned packages, and the dependencies an older version names.

A line means the same thing however its version came to be in scope. The
builder inputs are [`inputs/package-selection.tsv`](inputs/package-selection.tsv),
the pinned IDs as SHA-512 hashes, and
[`inputs/package-versions.tsv`](inputs/package-versions.tsv), the selected
versions as package keys. They are not part of the commons format, the root
does not cover them, and neither verifier reads them.


## The format in brief

```text
genesis.txt                                  the contract line and the genesis spine lines
YYYY/YYYY-MM-DD.txt                          five lines per package version that day, then two spine lines
roots/YYYY/YYYY-MM-DD.txt (+ .sig-*)         every root, archived by date
root.txt (+ .sig-*)                          a copy of the newest root
reports/signature-failures.tsv               packages that failed signature verification (not covered by the root)
```

The first line of every file is its contract name and nothing else. It tells
a reader what every later line looks like.

```text
# nuget-commons-day/v1
sha512:<package key> size:<bytes>
sha512:<package key> sha3-512:<package>
sha512:<package key> sha512:<package>
sha512:<package key>/files.sum sha3-512:<files.sum>
sha512:<package key>/files.sum sha512:<files.sum>
...
spine sha3-512:<spine hash>
spine sha512:<spine hash>

# nuget-commons-root/v1
date:2027-01-01
spine sha3-512:<spine hash of 2027/2027-01-01.txt>
spine sha512:<spine hash of 2027/2027-01-01.txt>
```

The package key is the SHA-512 of the lowercased ID, one space and the
lowercased normalized version. `files.sum` is the list of every file in the
package with its size and digests, generated from the archive by the rules in
the proposal. The commons stores only its digests. A package whose `files.sum`
can't be made has four lines, and the last is `sha512:<package key>/files.sum
none`. A day file with each package key replaced by `id version` has the same
lines as a `packages.sum`.

The spine hashes of a day are the SHA3-512 and SHA-512 of the day before's two
spine lines followed by this day's file up to its own spine lines. The first
day starts from `genesis.txt`, whose spine lines are the hashes of the origin,
`log.tegun.org`. The root copies the newest day's spine lines under a date and
is signed. Each file has exactly one valid encoding, and both verifiers reject
anything else. [`FORMAT.md`](FORMAT.md) gives the rules.

The first root is dated 2027-01-01 and covers 2011-01-07 through 2027-01-01:
5,839 day files and 4,779 package versions. Each later day adds a day file
and its own root (see [Daily pipeline](#daily-pipeline)). Every package
version the builder has bytes for has lines. There are no exclusions. A
package that fails signature verification keeps its lines, and the failure is
written to `reports/signature-failures.tsv`, outside the chain.


## Validating a package

To check a `.nupkg`, trust the root, check the chain, and find the package's
lines. With only a shell and OpenSSL 3.5, for `Newtonsoft.Json` 13.0.3:

```sh
# 1. Verify the root. keys/test/ holds this proof of concept's test keys; a real
#    verifier takes public keys from somewhere other than the repo it checks.
for s in ml-dsa-87 slh-dsa-shake-256s; do
  openssl pkeyutl -verify -pubin -inkey keys/test/$s.pem -sigfile root.txt.sig-$s -in root.txt
done
openssl dgst -sha384 -verify keys/test/rsa-3072.pem -signature root.txt.sig-rsa-3072 root.txt

# 2. Check the chain from genesis to the root: each day's spine lines hash the
#    day before's spine lines and this day's other lines.
prev=genesis.txt
for day in $(ls 20[0-9][0-9]/*.txt | sort); do
  want=$(tail -n 1 $day | cut -d: -f2)
  got=$( (tail -n 2 $prev; head -n -2 $day) | sha512sum | cut -d' ' -f1)
  [ "$want" = "$got" ] || echo "broken at $day"
  prev=$day
done
tail -n 2 $prev | diff - <(tail -n 2 root.txt) && echo "root matches $prev"

# 3. Find the package's lines by its package key.
key=$(printf '%s' 'newtonsoft.json 13.0.3' | sha512sum | cut -d' ' -f1)
grep -r "^sha512:$key[ /]" 20[0-9][0-9]/

# 4. Hash the package bytes; both digests and the size must match the lines.
curl -sSLo pkg.nupkg https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg
sha512sum pkg.nupkg; openssl dgst -sha3-512 -r pkg.nupkg; stat -c %s pkg.nupkg
```

The `files.sum` lines need the file list rebuilt from the archive.
`python3 tools/verify.py --package pkg.nupkg` does that, and checks all five
lines. `commons find <id> <version>` also prints a package's day and lines.

The day file is normally the package's publish date (UTC), shown on nuget.org
and in the catalog as `created`. A version the builder first saw after that
day was published is in the first day file published after the builder saw
it, so a search should cover later days too.

Step 2 follows the chain with SHA-512 only, for brevity. Today that is
enough: SHA-512 has no known practical attack. The SHA3-512 lines are for the
day that stops being true. Replace `sha512sum` with `openssl dgst -sha3-512
-r` and `tail -n 1` with `tail -n 2 | head -n 1` to follow the other family.
The tools below check both families at every step.


## What the commons is for

- **A dated release file for the registry.** Like an APT `Release` file, a
  root is a small signed file that fixes the contents of everything it
  covers. Here the unit is the day: each root fixes, through the spine, every
  day file through its date.
- **An independent witness.** The commons records what an anonymous client
  was served by nuget.org. It is meant to be built separately from any
  transparency log the registry runs, and compared against it. If the two
  disagree, that disagreement is the finding.
- **A recovery seed.** Every package version has its size, its package
  digests and its `files.sum` digests, under its package key, in its day. If
  a log were lost or found wrong, its spine could be rebuilt from the commons
  and checked against the spine hashes the commons holds.
- **A chain a reader checks with a hash tool.** Checking one package needs the
  signed root, the package's day file, and every day file after it, plus the
  public keys. A reader who already trusts an older spine hash needs only the
  days after it.

## What a commons-only deployment can know about a package

With only the commons and the package bytes, a verifier can know:

- The bytes are the agreed ones: the size and both package digests match the
  lines under a
  signed root.
- An anonymous client got the same bytes: the builder downloaded them from
  public endpoints and recorded what it received.
- Whether NuGet's verifier accepted the package on the builder's machine: a
  version that failed is listed in `reports/signature-failures.tsv` with the
  day it was checked and the reason. The report is outside the chain and
  unsigned, and the result depends on the date and the trust store.
- When it was present: by the end of the day file's date at the latest. For
  the backfill and for versions seen on time, that is NuGet's catalog
  `created` date. A version seen late is in a later day.
- Once a transparency log exists and a root cites it, that the log agreed
  with the commons on that day, and that the registry-wide admission rules
  the log enforces held. No root cites a log today.

It cannot know:

- Anything about the last day or so. A day is recorded only after it ends
  and its root is signed.
- Per-version evidence. There is no proof of who published a version or
  when within the day, only that it was present.
- Which versions of a package exist. A reader needs the version to compute
  the package key, so the commons can't list a package's versions or be
  searched by ID.
- Deletions and notices. The lines record that bytes existed. The commons does
  not record that a version was later deleted, deprecated, or flagged as
  vulnerable, or any other notice from the service.

## Build and verify

Requirements: .NET 10 or later and OpenSSL 3.5 or later with ML-DSA-87 and
SLH-DSA-SHAKE-256s enabled. `verify-history` and `publish` also need Git with
SHA-256 object-format support; `verify` works on any copy of the files. Where
the platform has no SHA3-512 (macOS), the tools use BouncyCastle's managed
implementation.

```sh
dotnet build tools/commons -c Release
commons() { dotnet tools/commons/bin/Release/net10.0/commons.dll "$@"; }
commons verify                 # or: commons verify --keys <trusted key directory>
commons verify-history
commons find Newtonsoft.Json 13.0.3
dotnet test tests/Commons.Tests
```

### Second witness

`tools/verify.py` is an independent verifier written with only the Python
standard library and OpenSSL. It shares no code with the C# tools, so a bug in
one implementation is unlikely to be repeated in the other.

```sh
python3 tools/verify.py        # or: python3 tools/verify.py --keys <trusted key directory>
```

`python3 tools/verify.py --package ARCHIVE...` checks package archives against
the commons. It reads the ID and version from the nuspec, rebuilds `files.sum`
from the archive itself, and compares all five lines.

The chain can also be checked with a hash tool alone, as step 2 of
[Validating a package](#validating-a-package) shows.

The tests build a small commons with the real tools, from small real package
archives. It has an empty day, a year boundary, a package with `files.sum
none`, a package that failed signature verification, and a late version. Both
verifiers must accept it. Both must reject tampered copies (a flipped byte, a
dropped package, reordered packages, a validly signed root with the wrong
spine lines, a missing signature, a stale `root.txt`, a genesis from another
origin). Both must also reject a file that breaks any rule of the one valid
form, a package with three lines, a `none` line beside a digest line, a wrong
key order, a missing spine line and a spine made without the contract line,
even when the spine lines are recomputed and the root re-signed. A GitHub Actions workflow runs the tests and both verifiers,
plus `verify-history`, on every push to `main`.

## Restore test

`tools/validate-latest` checks the commons the way a consumer would, with no
code shared with the builder. It verifies `root.txt` with the three pinned
keys, reads every day file under the strict rules, and checks the chain from
`genesis.txt` to the root. Then, for each pinned package, it takes the tip version as of
the root date and resolves its dependency closure from nuget.org on its own,
at the exact lower bound of each range. Every version in the closure is
downloaded. The test computes its size, both package digests and its own
`files.sum`, finds the lines by package key in the day file for its catalog
`created` date or a later one, and compares all five. A lower bound that does not exist
on nuget.org is reported and does not fail the package. A pinned package
passes when its tip and its whole closure are found. Results are in
[`reports/validate-latest.md`](reports/validate-latest.md).

```sh
dotnet run --project tools/validate-latest -c Release
```

## Building it

To rebuild the proof of concept, place the 1,200-package TSV at
`cache/top-packages.tsv`. It contains package IDs and is ignored by Git.

```sh
commons init-test-keys
commons pin-selection   # hashed pinned IDs to inputs/package-selection.tsv
commons select          # tips and closure, with the previous set, to inputs/package-versions.tsv
commons inventory       # catalog facts for the selected versions
commons fetch           # download, validate, and digest; --search DIR reuses local .nupkg files
commons build           # create and verify files without making Git commits
commons publish         # first run: genesis, every day and the first root in one commit; later runs: one commit and root per UTC day
git push origin main
```

`select` writes the plaintext set to ignored `cache/package-versions.tsv`
and the dependencies it could not follow to ignored `cache/unresolved.tsv`.
`inventory` reads the service index and discovers the registration, catalog
and package-base endpoints from it. `fetch` looks for each archive among local
`.nupkg` files of the same size first, and uses one whose SHA-512 matches the
catalog; otherwise it downloads it. It streams each archive once through
SHA-512 and SHA3-512, checks the catalog SHA-512, generates `files.sum` and
hashes it, and runs NuGet's signature verifier. Archives are kept under
ignored `cache/archives/`; only digests are committed.

A download that fails, or whose size or SHA-512 does not match the catalog,
gives no digest. The version has no lines yet and is tried again on the next
run. A package whose `files.sum` can't be generated gets four lines ending in
`files.sum none`. A package that fails NuGet signature verification keeps its
lines, and `build` and `publish` write the failure to
`reports/signature-failures.tsv`.

`publish` requires a clean SHA-256 worktree and the test signing keys in
`keys/test-private/`. With no published roots, it commits everything under
`genesis.txt`, every day file and one root dated the inventory's last day.
After that it never rewrites a published day: each new day gets one commit
with its day file, a signed archived root, the latest root copies, and any
new rows of the signature report. A
version not yet recorded goes in the day it was created, or in the first new
day when its creation day is already published. Production signer selection,
keys, legal review and deployment are open decisions in
[`QUESTIONS.md`](QUESTIONS.md).

Three more commands support the checks in [`REPORT.md`](REPORT.md):
`files-sum <nupkg> <id> <version>` prints a package's `files.sum`,
`compare-sum <packages.sum>` runs the substitution test against a
`packages.sum` file, and `measure` regenerates every `files.sum` and records
its size and contents.

## Daily pipeline

[`.github/workflows/daily.yml`](.github/workflows/daily.yml) runs at 06:00
UTC and can be started by hand. It runs `commons daily`, which needs only the
commons, the signing keys and the pinned ID list:

1. Recompute the package set (tips and closure) through the last complete UTC
   day. If `inputs/package-versions.tsv` changes, commit it.
2. List every selected version whose package key is not already in a day
   file.
3. Fetch and validate those versions as `fetch` does.
4. Append each day from the one after the latest root through the last
   complete UTC day, one commit per day.

A version stays in the commons once recorded, even after a new tip no longer
needs it. The workflow then runs both verifiers and `verify-history`, and
pushes to `main` as a fast-forward. History is append-only from the first
root,
so a clone stays current with `git pull`. A missed run is caught up by the
next one. The pinned ID list is the repository secret `PINNED_PACKAGES`, which
holds `cache/top-packages.tsv` gzipped and base64-encoded, since plaintext IDs
are not committed:

```sh
gzip -9c cache/top-packages.tsv | base64 -w0 | gh secret set PINNED_PACKAGES
```
