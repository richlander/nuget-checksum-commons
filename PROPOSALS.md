# Proposals

**Not normative.** Nothing here is part of the commons format. `FORMAT.md` is
the format; none of these is implemented. Each entry says what it is for,
what it would change in `FORMAT.md`, and what is undecided.

## Root field citing a transparency log checkpoint

**For.** To tie the commons to a transparency log run by the registry. A root
would name the log checkpoint that closes its day, so anyone holding both can
check that they agree on that day, and a verifier with only the commons knows
which log state to compare against.

**Change to FORMAT.md.** The v1 root header has fixed fields, so this needs a
new root version (`nuget-commons-root/v2`) with one more header field, or a
new kind of data row in the root, for example
`sha512:<checkpoint> sha3-512:<checkpoint> log-checkpoint.txt` linking a file
that holds the checkpoint as published by the log. A file keeps the log's own
format out of the root.

**Undecided.** Which log and which checkpoint format. What "closes a day"
means when the log's checkpoints are not aligned to UTC days. Whether the
commons builder fetches the checkpoint itself or receives it. What a root says
when no checkpoint is available.

## Discrepancies file

**For.** To record, under the root, any case where a row and a transparency log
disagree. The builder publishes its row as fetched and lists the disagreement
here, so a discrepancy is visible and never silently resolved.

**Change to FORMAT.md.** A new file, `checksums/discrepancies.txt`, shaped like
`exclusions.txt`: a header `nuget-commons-discrepancies/v1 3 5`, sorted
append-only rows of date, name hash, name/version hash, version, and a short
kind, and one more link row in the root. The file would be present and
header-only when there are none.

**Undecided.** The set of kinds (digest differs, version missing from the log,
version missing from the commons). Whether rows also carry the log's digests.
Whether a discrepancy can later be marked resolved, or only followed by a new
row.

## Daily prefix list

**For.** To record, each day, the state of reserved ID prefixes on nuget.org, so
a verifier can tell whether a package ID was under a reserved prefix on a
given day.

**Change to FORMAT.md.** A new file per day or per year, linked from the root,
with one row per reserved prefix: the prefix, its mode, and its current prefix
package, or an explicit `none`. The file is rewritten in full each day, so it
needs its own day-keyed path rather than an append-only file.

**Undecided.** Whether prefixes are written in plaintext or hashed. Rows hash
package names today; prefixes are public on nuget.org, but plaintext would
differ from every other file. Which modes exist and how they are spelled.
What "prefix package" means for a prefix with several owners. Whether to store
the full list daily or only changes.

## Deletions and service notices

**For.** A row says that bytes existed on a day. It says nothing about later
deletion, deprecation, vulnerability notices, or other notices from the
service. Carrying them would let a verifier with only the commons know more
than that the bytes once existed.

**Change to FORMAT.md.** One or more new append-only files linked from the
root, with rows of date, name hash, name/version hash, version, and kind. A
deletion never removes the original row.

**Undecided.** Which notices are in scope, and whether notice text or only a
kind is carried. Whether deletions on nuget.org are observable to an
anonymous client in a way the builder can record reliably. How a notice that
is later withdrawn is recorded.

## Late admission of old versions

**Adopted in part.** `FORMAT.md` now files a version first seen after its
publish day was published in the first day published after that, so a row's
day means "present by" for every row. That covers old dependencies that a new
pinned release needs and versions whose validation finished late. What
remains open is below.

**For.** To add a version to the commons after its day file has been
published, once real keys sign and genesis can no longer be regenerated. The
cases are a version that was never in scope, such as an old dependency a new
pinned release needs, and a version whose day was published before the
builder saw it.

**Change to FORMAT.md.** `FORMAT.md` already admits a version from
`exclusions.txt` by giving it a row in a later day file. A general rule would
extend that to any version: a row in the day file of the day it was admitted.
That changes what the day means for such a row, from the day the version was
published to the day the commons recorded it. FORMAT.md would have to say so,
since a row must mean the same thing however it got there.

**Undecided.** Whether the original publish date is carried anywhere, for
example in a separate file the root covers. Who may re-admit an excluded
version, and on what evidence.
