# Package Checksum Commons format v1

This file is the normative format for the proof of concept. It follows the
specification in `richlander/nuget-specs`,
`nuget-package-checksum-commons.md` (updated January 1, 2027). Where this file
and that specification differ, the differences are listed in `REPORT.md`.
`SPEC.md` is the original proposal and is kept for its history.

A day file holds one line per fact, in the line format of the
[NuGet Package Integrity Proposal](https://gist.github.com/richlander/0e3a0abdbff6d03faa5c96824a4024e4)
and its [`nuget-checksum/v1`](https://github.com/richlander/checksum-exploration)
checksum files. Each line is a target, one space and a value. Each package
version is identified by a package key, the SHA-512 of its ID and version, so
no package ID and no version appear in clear text. The day files are chained:
the last two lines of each day file are its spine lines, a hash of the day
before's spine lines and this day's lines. A signed root names the spine lines
of the newest day. The chain is a list, so a reader needs a hash tool and no
proofs.

Days are UTC. Package IDs are lowercased with the Unicode simple lowercase
mapping (`UnicodeData.txt` field 13), one code point at a time, with no Unicode
normalization. This is .NET's `ToLowerInvariant` and the casing nuget.org uses
for package paths. It is not Python's `str.lower()`, which applies full case
mappings (for example, `İ` becomes two code points). Every ID in the current
set is ASCII, where all of these agree. Versions use NuGet normalization,
lowercased and without build metadata.

## Layout

```text
genesis.txt
YYYY/YYYY-MM-DD.txt
roots/YYYY/YYYY-MM-DD.txt
roots/YYYY/YYYY-MM-DD.txt.sig-<algorithm>
root.txt
root.txt.sig-<algorithm>
```

| File | Holds | Changes |
| --- | --- | --- |
| `genesis.txt` | The contract line and the genesis spine lines | Written once |
| `YYYY/YYYY-MM-DD.txt` | A day file: the lines for the packages of that day, then its spine lines | Written once |
| `roots/YYYY/YYYY-MM-DD.txt` | That day's root | Written once |
| `roots/YYYY/YYYY-MM-DD.txt.sig-<algorithm>` | One signature over that day's root, per algorithm | Written once |
| `root.txt` and its signatures | Copies of the newest root and its signatures | Replaced daily |

Every day from the first package's day through the newest root has a day file.
The repository also holds tools, documentation, the builder's inputs under
`inputs/` and reports under `reports/`. None of those are part of the format,
and no root covers them.

## First line

The first line of every file is its contract name and nothing else, byte for
byte.

| File | First line |
| --- | --- |
| Day file and `genesis.txt` | `# nuget-commons-day/v1` |
| Root | `# nuget-commons-root/v1` |

A first line with anything after the name is invalid.

## Package key

The package key is the SHA-512 of the lowercased package ID, one space and the
lowercased normalized version, as UTF-8 with no line ending, in lower-case hex.

```text
newtonsoft.json 13.0.3
0cebaf921dc29171183cdae2df4421e05454b4677b5890b574e52b6f1189143ac66886ea29470222e178a8edf737c9f074ef40bde0b66d502d9e0d81d7383b7f

example.package 2.0.0-rc.1
81746e3a7b331f416b7575b6ae112213462b20e622b18c8ef94a541363def1a48d0a0d42d5320f93b4f4d0cdabded6641c7ab160ec91934b7fa8586048534d35
```

The second vector is `Example.Package 2.0.0-RC.1+build` before normalization.

The key is SHA-512 only. It is a lookup key, not an integrity claim. Someone who
knows a name and a version can compute it and search for it. Someone who does
not can't read a name or a version from it, and can't list the versions of a
package.

## Day files

`YYYY/YYYY-MM-DD.txt` has five lines for each package version, then two spine
lines:

```text
# nuget-commons-day/v1
sha512:<package key> size:<bytes>
sha512:<package key> sha3-512:<package SHA3-512>
sha512:<package key> sha512:<package SHA-512>
sha512:<package key>/files.sum sha3-512:<files.sum SHA3-512>
sha512:<package key>/files.sum sha512:<files.sum SHA-512>
spine sha3-512:<spine hash>
spine sha512:<spine hash>
```

- **The target** is `sha512:` and the package key. For the `files.sum` lines,
  `/files.sum` follows the key.
- **The value** is a key, a colon and data. The keys are `size`, `sha512` and
  `sha3-512`. `size` is the number of bytes in the `.nupkg`. The package
  digests cover the same bytes, the values `sha512sum` and
  `openssl dgst -sha3-512` print.
- **The `files.sum` digests** cover the `files.sum` that anyone can generate
  from the archive by the proposal's rules: the line `# nuget-checksum/v1`,
  then one `size`, `sha3-512` and `sha512` line for every file entry, named
  exactly as in the archive. The commons stores the digests, not the file. An
  archive can list a name more than once. When every entry with that name has
  identical bytes, they are one file, listed once.
- **A package whose `files.sum` can't be made** has four lines. The last says
  so:

  ```text
  sha512:<package key> size:<bytes>
  sha512:<package key> sha3-512:<package SHA3-512>
  sha512:<package key> sha512:<package SHA-512>
  sha512:<package key>/files.sum none
  ```

  A `files.sum` can't be made when two entries have the same name and
  different bytes, or names that differ only in ASCII case. `none` is valid
  only on the `files.sum` target, and only alone.
- **Every package version has these five lines, or these four.** Anything else
  is invalid.
- **A day with no packages** is the contract line and the two spine lines.

A package version is in the day file for the UTC day it was published (the
catalog's `created`), unless that day file was already published when the
builder first saw the version. Then its lines are in the first day file
published after that. A version's lines are never in a day before its publish
day. A day file, once published, never changes.

A package key appears in at most one day file. A package SHA-512 digest
identifies only one package version across the commons.

Every package version the builder has bytes for has lines. A package that
fails NuGet signature verification keeps its lines. The failure is written to
`reports/signature-failures.tsv`, with the day it was checked, its day file,
its package key and the reason. That report is not part of the format and no
root covers it.

## Spine lines

The last two lines of a day file are its spine lines, `sha3-512` first:

```text
spine sha3-512:<spine hash>
spine sha512:<spine hash>
```

Both hashes are made over the same input:

1. The two spine lines of the day before, as they are in that file, each with
   its LF.
2. This day's file up to its spine lines: the contract line and every package
   line, each with its LF.

The first day's "day before" is `genesis.txt`. Its spine lines are the SHA3-512
and SHA-512 of the origin, `log.tegun.org`, as UTF-8 with no line ending:

```text
# nuget-commons-day/v1
spine sha3-512:26663314e42a3db1d22fb15cf59e94ecd712c651d7d4866f1f9ab1c7f356308ca7641ca3042d194ea0ced7f59f37687a770e5b18c1789332a6c3d4e6172b7cfa
spine sha512:057bfa45d37033d4bdfd2c6d3fbf5d4eaac89d4a1ae93eb860f27acf7a8e19d0d2b8a4ede3ac59c3a1a32f1b1e2f789a79f99fc5175332fef9be698f8f394b12
```

The check for one day is one line with a hash tool:

```sh
(tail -n 2 2011/2011-01-07.txt; head -n -2 2011/2011-01-08.txt) | sha512sum
(tail -n 2 2011/2011-01-07.txt; head -n -2 2011/2011-01-08.txt) | openssl dgst -sha3-512 -r
```

The output must equal the last and second-to-last lines of
`2011/2011-01-08.txt`.

## Root and signatures

A root is `roots/YYYY/YYYY-MM-DD.txt`:

```text
# nuget-commons-root/v1
date:2027-01-01
spine sha3-512:<spine hash of 2027/2027-01-01.txt>
spine sha512:<spine hash of 2027/2027-01-01.txt>
```

The date is the first line after the contract name. It has no target. The
spine lines are a copy of the last two lines of that day's file. The root adds
no link of its own: the spine lines already cover every day before.

The first root covers every day from the first package's day through its own
date. After it, there is one root for every day, with no gaps. Days before the
first root are not individually signed. Their dates are NuGet's account of
history, and a root signed later can't witness them.

Each root has detached binary signature files:

```text
roots/YYYY/YYYY-MM-DD.txt.sig-ml-dsa-87
roots/YYYY/YYYY-MM-DD.txt.sig-slh-dsa-shake-256s
roots/YYYY/YYYY-MM-DD.txt.sig-rsa-3072
```

ML-DSA-87 and SLH-DSA-SHAKE-256s sign the raw root bytes through OpenSSL's
`pkeyutl` interface. RSA uses a 3072-bit key with SHA-384. Public keys are
pinned in `keys/test/`. These are test keys and carry no authority. A verifier
should take public keys from somewhere other than the repository it is
verifying; both verifiers accept `--keys DIR` for that. `root.txt` and its
signatures are byte-for-byte copies of the newest root and its signatures.

## Order

- In a day file, packages sort by package key in byte order.
- Within a package, its own lines come first, then its `files.sum` lines.
  Within a target, `size` comes first, then `sha3-512`, then `sha512`.
- The spine lines come last, `sha3-512` first.
- In a root, the date line comes first, then the spine lines, `sha3-512` first.

## One valid form

Any content has exactly one valid encoding. A reader rejects a file that breaks
any of these:

- UTF-8 without a byte order mark, with LF line endings, and the file ends
  with one LF.
- Exactly one space between target and value. No leading or trailing spaces.
- Lower-case hex. A `sha512` or `sha3-512` value, and a package key, is
  exactly 128 hex characters.
- `size` is a whole number of bytes in base 10, with no sign and no leading
  zeros.
- No blank lines, no comment lines after the first line, and no duplicate
  lines.
- Every package has five lines, or four ending in `files.sum none`.
- Lines are in the order above.
- The file ends with the two spine lines, and they match the hash of their
  input.

## Matching a checksum file

With `id version` in place of `sha512:<package key>`, a package version's
lines equal the `size`, `sha512` and `files.sum` `sha512` lines of a
`packages.sum` for the same package. For Newtonsoft.Json 13.0.3, the commons
has, in `2023/2023-03-08.txt`:

```text
sha512:0cebaf921dc29171183cdae2df4421e05454b4677b5890b574e52b6f1189143ac66886ea29470222e178a8edf737c9f074ef40bde0b66d502d9e0d81d7383b7f size:2441966
sha512:0cebaf921dc29171183cdae2df4421e05454b4677b5890b574e52b6f1189143ac66886ea29470222e178a8edf737c9f074ef40bde0b66d502d9e0d81d7383b7f sha512:99b252bc77d1c5f5f7b51fd4ea7d5653e9961d7b3061cf9207f8643a9c7cc9965eebc84d6467f2989bb4723b1a244915cc232a78f894e8b748ca882a7c89fb92
sha512:0cebaf921dc29171183cdae2df4421e05454b4677b5890b574e52b6f1189143ac66886ea29470222e178a8edf737c9f074ef40bde0b66d502d9e0d81d7383b7f/files.sum sha512:bccda38ffef65814191cfe3d0ab05a67b9f24a4d780cb4c0aa2330c009b41859a855efd44eff5f7037bec642a30bafb5ed7d18aaaea97c3a0aaef773480e922c
```

and `packages.sum` has:

```text
newtonsoft.json 13.0.3 size:2441966
newtonsoft.json 13.0.3 sha512:99b252bc77d1c5f5f7b51fd4ea7d5653e9961d7b3061cf9207f8643a9c7cc9965eebc84d6467f2989bb4723b1a244915cc232a78f894e8b748ca882a7c89fb92
newtonsoft.json 13.0.3/files.sum sha512:bccda38ffef65814191cfe3d0ab05a67b9f24a4d780cb4c0aa2330c009b41859a855efd44eff5f7037bec642a30bafb5ed7d18aaaea97c3a0aaef773480e922c
```
