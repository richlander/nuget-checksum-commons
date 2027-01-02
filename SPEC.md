# Package Checksum Commons: specification

> This is the original proposal, pinned for its history. The proof of concept
> now follows the specification in the private `richlander/nuget-specs`
> repository, `nuget-package-checksum-commons.md`, updated January 1, 2027:
> five lines per package version under a package key, day files chained by
> spine lines from `genesis.txt`, and no exclusions.
> [`FORMAT.md`](FORMAT.md) is the normative format, and
> [`QUESTIONS.md`](QUESTIONS.md) lists the open decisions.

Dec 19, 2026 · Rich Lander

## Summary

The Package Checksum Commons is a public git repository holding the digests of every package on nuget.org, one row per package version, in daily files chained together under a single signed root. It contains hashes only, no package names in clear text, and anyone with a git client can mirror it.

**We are starting with a proof of concept that covers 1,200 packages:** the most downloaded packages on nuget.org. It exercises the row format, the daily files, the chain and the signed root from end to end, on a set small enough for anyone to inspect and rebuild. This specification describes the full design. We will use this exercise to assess the approach and adapt as we go.

The commons is preparation. The risk it addresses is the failure of a widely used cryptographic algorithm. That would be a global event, not something particular to NuGet, and it would fall hardest on organizations that had not prepared. The commons is the safeguard, and the first part of a multi-step plan to prepare nuget.org for such an event.

Its claim is narrow: it records which package bytes existed on nuget.org as of each day. As a single act of preparation it is broad. If an algorithm failed before the remaining steps were in place, the commons alone would be a strong base for rehabilitating the registry. Every package could be checked against it and vouched for again.

We expect other projects and organizations to take similar public steps. The need for Let’s Encrypt to replace its RSA 2048 intermediate certificates is analogous.

**Context.** On December 2, 2026, Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle issued a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) supporting U.S. government guidance to move to the NIST post-quantum algorithms as soon as possible. [Chrome has announced](https://blog.google/security/keeping-https-connections-safe-in-chrome/) that in March 2027 it will stop trusting TLS certificates that chain to an ECDSA P-256 certificate authority, and that replacements should come from an authority that is ideally [CNSA 1.0 compliant](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). [Let’s Encrypt now recommends](https://letsencrypt.org/2026/12/03/crypto-algorithms) 3072 bits as the minimum RSA key length.

This specification is a direct implication of those statements. Its position has two parts:

- **Move to post-quantum algorithms as soon as possible.**
- **In the interim, use nothing weaker than the [CNSA 1.0](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite) algorithms.**

Many packages on nuget.org carry repository signatures made with RSA 2048, which is below that interim minimum. The commons protects them. It records their digests now, in a form that does not depend on those signatures, and its own root is signed with post-quantum algorithms and with RSA at 3072 bits or stronger.

**The commons uses CNSA 2.0 as its minimum.** It can be verified from end to end using only CNSA 2.0 algorithms: SHA-512 for every package digest and every link in the chain, and ML-DSA-87 for a signature on the root. The SHA3-512 digests and the other signatures are additional protection layered on top, in case CNSA 2.0 as defined today is not sufficient.

**The plan ends with nuget.org being, at least, CNSA 2.0 compliant.** CNSA is the measure for each step.

| Stage | State of nuget.org |
| --- | --- |
| Today | Many packages rest on RSA 2048 signatures, which are below CNSA 1.0 |
| The safeguard, this specification | The commons records every package in a form that can be verified within CNSA 2.0 |
| End of the plan | Everything nuget.org signs and everything a client verifies can be done within CNSA 2.0 |

| Property | Choice |
| --- | --- |
| Form | A git repository of plain text files |
| Hash | SHA-512 and SHA3-512 for the package digest and for the chain between files. SHA-512 for the name digests |
| Names | Hashed. Versions are in clear text |
| Cadence | One file per UTC day. The root is updated and signed daily |
| Uptime needed from users | None. A copy is useful on its own |
| Trust | Two anchors that cover each other. Signatures on the root say who published it. Independent copies held by partners still stand if the signatures fail |

Each row carries the package digest in two hash families, SHA-512 and SHA3-512, and the chain between files does the same. The name digests are SHA-512 only. From its first day, the commons does not depend on any single hash family.

**This is not a prediction.** We are not forecasting that SHA-2, or any other algorithm, will fail. We have no non-public information. We are working from the same information as the broader community.

- **Information is scarce.** The joint statement from industry is brief. It supports U.S. government guidance to move to the NIST post-quantum standards as soon as possible, and it gives no reason of its own. We read it as a strong signal that a new risk is understood by a few.
- **Government guidance is general.** The government’s statement gives the reason in general terms: discoveries that affect the security of some cryptography in use today. It names no algorithm, and it assesses no immediate and widespread threat. [Executive Order 14412](https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm) sets 2030 and 2031 as the dates for the most important federal systems. It points to the NIST standards and does not give clear guidance on which algorithms or strengths to target. We are choosing to interpret “NIST standards” as CNSA, because it contains NIST standards, is recommended by Chrome and is the most comprehensive standard we are aware of.
- **The risk could be broader than what has been named.** There is already a strong sign that elliptic-curve cryptography carries risk: Chrome’s notice calls out elliptic-curve signing. We take the pragmatic view that it may not stop there.
- **Large users of cryptography need to assess the risk for themselves.** The guidance appears to put web scenarios ahead of code signing. As an industry, converting the web first makes sense. That does not mean code signing starts after the web is converted. The order only holds when the two use the same cryptography. If a web deployment uses RSA and a code signing deployment uses elliptic curves, and elliptic curves fall, the code signing deployment fails. Each large user should decide whether its project should be earlier or later, and should be open and transparent with its users on any perceived risks and migration burden that they may need to take on. For NuGet, a package signature has to hold for as long as the package is in use, which can be decades, and a TLS certificate can be replaced without concern for past usage. We are choosing to treat a package signed with RSA 2048 as higher risk than a TLS certificate that uses RSA 4096.
- **Hashing has no guidance of its own.** The joint statement points to the NIST post-quantum standards, which cover signing and key establishment and offer no guidance on hash algorithms. As we read it, a post-quantum approach to hashing has two options: a longer digest, or more than one algorithm. The commons does both, with 512-bit digests from SHA-2 and from SHA-3. The NIST post-quantum algorithms themselves draw on both families, presumably for similar reasons. The attacks on hashing are set out under Attacks and challenges.
- **We make no claim about what is more likely to fail.** That includes whether the weakness would be in an algorithm family, such as SHA-2, or in a particular length, such as SHA2-512. Our only view is that doing nothing is not well advised.
- **Covering our bases costs little, and inadequate preparation would cost vastly more.** The price is one more digest for each package and each file. Our preparation is aimed entirely at preventing worst case scenarios.
- **Nothing new needs to be invented.** Smart choices among existing, standard techniques are enough to resolve the risk for NuGet.

## Attacks and challenges

The commons prepares for the failure of an algorithm that packages, or the commons itself, depend on. Each row names one case and what the commons does about it.

| Attack or failure | What it would mean | What the commons provides |
| --- | --- | --- |
| RSA 2048 falls | Signatures and timestamps on most packages could be forged, and nothing would tell a genuine package from a forged one. This is the primary reason for the commons. RSA falling at every length is the same case. | A record of every package’s digests, made before the failure, that does not depend on RSA. Every package can be checked against it and vouched for again. |
| SHA-2 falls | A SHA-512 digest would no longer prove which bytes it was made from. | A SHA3-512 digest in every row and every link of the chain. |
| A pre-image attack on a hash | A different file is made to match the digest of a package that is already published. It would reach every package ever published. | Two digests from different families. One file would have to match both. |
| A collision attack on a hash | A publisher prepares two files with the same digest, publishes one and swaps in the other later. It applies to a package published today as much as to an old one, and it cannot be prepared after the fact. A longer signing key does not help, because a signature is made over the digest. | The same two digests. The second file would have to collide in both families at once. |
| The algorithm behind a commons signature falls | A forged root could carry a valid signature. | Signatures from several algorithm families, post-quantum included, and copies held by partners. |
| The commons is altered, or a signing key is stolen | History could be rewritten with no algorithm failing. | The chain, a signed root on every commit, and independent copies that would disagree with the altered one. |
| A rolled-back copy is served | An old root is still a validly signed file. A mirror could serve last month’s root, and every signature would check. | Each root carries its date, and every day has a root. A verifier that checks the date can tell a stale copy from a current one. |
| The package store is altered | A package is replaced on nuget.org with no algorithm failing. | A public record, held outside the store, that the replaced package would not match. |

No [collision](https://en.wikipedia.org/wiki/Collision_attack) or [pre-image](https://en.wikipedia.org/wiki/Preimage_attack) attack is known for SHA-2 or SHA-3. SHA-1 has fallen to collisions and still has no practical pre-image attack.

**What the commons does not address.** It records what nuget.org holds. A package that was malicious when it was published is recorded as it stands. Tampering is different: the process includes due diligence to establish, as a pre-condition, that packages have not been tampered with. The tool that builds the commons validates the repository signature on every package, and the author signature where there is one. Any failure is a hard error. We believe the cryptography is sound today, so a tampered package would be the result of an attack. We are not aware of any such attack on nuget.org. This check is only meaningful before a break. If RSA 2048 falls, a signature can no longer show that a package is untampered. That is the entire purpose of the preparation.

## What the commons depends on

The commons stands on its own. It needs no running service and no protocol, only a git client, and it does not depend on any single hash family.

- **The commons records two digests for every package** and chains its files in both hash families. It survives the loss of SHA-2 without rehashing the archive.
- **The commons is plain files, with nothing to run.** The first field of a row is the digest every tool computes. It is what people will actually clone, search and compare.
- **Coverage is not complete on every column, by choice.** The package digest is the fact that must survive, so it is in both families. The name digests are lookup keys, so they are in SHA-512 only. Anyone can recompute them in another hash from a list of names.
- **If the package bytes are lost,** a row in the commons is enough to accept a copy from anyone.

Carrying both package digests changes what must be rehearsed. The emergency exercise is not rehashing fifteen years of packages. It is verifying with the second digest, and a custodian can do that independently when NuGet is the party in doubt.

## Row format

One row is one package version. A row is a single statement: these digests all describe the same package. Keeping them on one line is what ties them together.

```
sha512:<package digest> sha3-512:<package digest> sha512:<name digest> sha512:<name and version digest> 13.0.3
```

| Field | Holds | Computed over |
| --- | --- | --- |
| 1 | Package digest, SHA-512 | The package file exactly as stored. The value `sha512sum` prints |
| 2 | Package digest, SHA3-512 | The same bytes. The value `openssl dgst -sha3-512` prints |
| 3 | Name digest, SHA-512 | The lowercased package ID, as UTF-8, with nothing after it |
| 4 | Name and version digest, SHA-512 | The lowercased package ID, a slash and the normalized version, as UTF-8 |
| 5 | Version | The normalized version, in clear text |

**Rules**

- Fields are separated by one space. A row ends with a line feed. There are no carriage returns and no byte order mark.
- Every digest is written as the algorithm name, a colon and lowercase hexadecimal. The names are `sha512` and `sha3-512`. No other spellings are allowed. These are the spellings OpenSSL’s tools accept.
- Every digest carries its own label, so a single row copied into an issue or a partner’s notice still explains itself, and a row from a commons in another hash cannot be mistaken for this one.
- Rows in a file, after its first line, are sorted by the whole line, byte by byte. The order is reproducible and reveals nothing.
- The package ID and version are lowercased and normalized, following NuGet’s own normalization rules.
- Name digests are not salted. Everything needed to use the commons is public, so a researcher or a scanner needs nothing from the registry.

The name digest lets a reader find every row for a package. The name and version digest identifies one version. Someone who already knows a name can compute both and look them up. Someone who does not learns nothing from the row.

**The first line of a day file** says what the file is: a format tag, the date and the number of rows that follow.

```
nuget-commons-day/v1 2027-01-15 3141
```

- **Every day file has this line,** busy or quiet. A day with no packages is this line alone, with a count of zero. No parser needs a special case, and a zero-byte file is always a fault.
- **The count catches a file that was cut short.**
- **The date travels with the file,** so a copy taken out of the repository still says which day it is, and no two day files are identical.
- **There are no column headers.** The format tag fixes the five fields and their order. The repository’s readme lists them for people.

A file says what it is before it says anything else.

## Repository layout

```
root.txt
root.txt.sig-<algorithm>
roots/2027/2027-01-15.txt
roots/2027/2027-01-15.txt.sig-<algorithm>
2027/index.txt
2027/2027-01-15.txt
2027/2027-01-14.txt
2011/index.txt
2011/2011-01-07.txt
```

| File | Holds | Changes |
| --- | --- | --- |
| `YYYY/YYYY-MM-DD.txt` | A day file: the rows for packages that became public on that UTC day | Written once |
| `YYYY/index.txt` | A year index: one line per day file in that year | Appended to daily during its year, then fixed |
| `roots/YYYY/YYYY-MM-DD.txt` | That day’s root | Written once |
| `roots/YYYY/YYYY-MM-DD.txt.sig-<algorithm>` | One signature over that day’s root, per algorithm | Written once. More may be added |
| `root.txt` | A copy of the newest root | Replaced daily |

**Rules**

- **One file per day.** Day files stay small enough for any tool, editor or device to open, which a single file for the archive would not.
- **Every day has a file,** including a day with no packages, whose file is its first line alone. A missing day is never normal.
- **A package belongs to the day it became public,** in UTC. For the existing archive only, the creation date stands in for the day of publication. Do not use nuget.org’s published date, which is set to the year 1900 for unlisted packages.
- **Unlisted packages are included.** Versions with no bytes have no row.
- **The repository uses git’s SHA-256 object format,** which is fixed when a repository is created.
- **History is never rewritten.** There is one commit per day, and no force pushes.

**The backfilled years are NuGet’s own account of history.** Day files for the existing archive are placed by the creation date in nuget.org’s database. The digests in them can be checked against package bytes by anyone. The dates cannot, because nothing independent witnessed them.

## Chaining

Each level commits to the one below it with two digests of the same file: SHA-512 and SHA3-512. The rows stay SHA-512 only. The chain is a spine in both hash families.

**Year index.** One line per day file, in date order.

```
sha512:<digest of the day file> sha3-512:<digest of the day file> 2027-01-15.txt
```

**Root.** A header, the date, a link to the previous day’s root and one line per year index, in year order.

```
nuget-commons-root/v1
2027-01-15
sha512:<digest of the previous root> sha3-512:<digest of the previous root>
sha512:<digest> sha3-512:<digest> 2011/index.txt
sha512:<digest> sha3-512:<digest> 2027/index.txt
```

| Link | From | To |
| --- | --- | --- |
| Rows | A day file | The packages made public that day |
| Day digests | A year index | Every day file in the year |
| Year digests | The root | Every year index |
| Previous root | Each day’s root | The root of the day before |

**Why two families in the row and in the chain.** The two reinforce each other. The SHA3-512 chain fixes every file byte for byte, so it pins each row. The SHA3-512 package digest in the row pins the package bytes. If SHA-2 falls, the commons still proves package bytes on its own.

| If this falls | Rows | Chain | The commons still proves bytes |
| --- | --- | --- | --- |
| SHA-2 | Field 2 holds | The SHA3-512 digests hold | Yes |
| SHA-3 | Field 1 holds | The SHA-512 digests hold | Yes |
| Both together | Nothing holds | Nothing holds | No. This is the stated limit |

A chain in two families with rows in one would preserve only the record of which SHA-512 digests were published. It would not make a broken digest prove bytes again. That is why the package digest is in both.

**What is not covered.** The name digests are SHA-512 only. If SHA-2 falls, a second name could be found with the same digest as a real one. That gains an attacker very little, for the reasons given under Publishing. The repository’s git history uses SHA-256 objects, so it is in the same family as field 1, and the SHA3-512 chain covers that too.

The first root links to the digest of an empty file.

The previous-root link makes the roots a chain in their own right. Anyone holding an old root can walk forward from it and confirm that nothing recorded then has changed since. Git history gives the same assurance a second way, and each mirror’s copy gives it a third.

A backfilled day file can change the index of a past year, and so the root, only once: at the initial load. After that a past year’s index is fixed.

## Signing the root

Each day’s root is signed. Signatures are detached files beside the root, one per algorithm, so algorithms can be added or retired without touching the root.

**Every commit carries a signed root.** The daily commit adds that day’s root and its signature files together, and replaces `root.txt` and its signature files with copies. This is the pattern of a `.sig` file beside a tarball: the signature is a separate file that any tool can check without understanding git. Git commit signing is not used. It offers classical algorithms only, and git’s SHA-256 object IDs add nothing the chain inside the files does not already cover in two hash families.

- **Three signatures to start:** ML-DSA-87, which CNSA 2.0 specifies, a second post-quantum algorithm from a different family, and RSA at 3072 bits or stronger.
- **Signers are plain pinned keys,** listed in the repository and announced by service notice before first use.
- **Old roots can be signed again.** When a new algorithm is adopted, a signature in it can be added for every past root.

**The commons has two trust anchors, and each covers a failure of the other.**

| Anchor | What it establishes | What it cannot do |
| --- | --- | --- |
| Signatures on the root | Who published the content. This is the only anchor for someone with no earlier copy, for a copy fetched from an untrusted mirror and for each new day. Through the SHA3-512 chain it also holds if SHA-256 fails and git’s object IDs stop meaning anything | Survive a break of every signature algorithm in use. Show that NuGet signed two different versions |
| Independent copies held by partners | That this content existed on a given day. A copy a partner has held since last year is a fact, and it needs no signature | Vouch for a day the partner has not fetched yet. Help someone who has no partner to ask |

If the signature algorithms fail, a copy held by a trusted partner can still be trusted. If no partner is at hand, the signature is what a newcomer relies on. Neither is optional.

**At least one signer must not depend on SHA-2 internally.** A signature scheme hashes the message before signing it. A signature that uses SHA-2 for that step falls with SHA-2, whatever the strength of its key.

The .NET SDK carries the root digests known at its build, and can print them. Every distribution that builds .NET from source then carries and signs them too.

## Publishing

**Daily, by UTC day.** Shortly after a day ends, its day file is written, the year index gains a line, a new root is written and signed and the day is committed.

**Source of the rows.** nuget.org’s package store, hashed directly. Target: January 2027, to protect packages signed with RSA 2048.

**The initial load** hashes the whole archive and writes every day file back to the first package. It is the most important snapshot, because it captures about fifteen years of packages in one pass. The same pass computes each package’s SHA3-512 digest for the row, so the bytes are read once.

**If SHA-2 falls.** The commons keeps working as it stands. A package is checked against field 2, and a copy of the commons is checked against the SHA3-512 chain. A rebuild of the name digests in SHA3-512 would be warranted, but not on an emergency schedule. It can be generated from this commons and a list of names, without reading package bytes.

The risk in the meantime is very narrow, to the point of being close to non-existent. Lookups would still use SHA-512 name digests. An attacker would have to find a different name and version with the same digest as a real one, make it a legal package ID and publish it on nuget.org in plain view. That would put two rows under one lookup key, which is an error on its face. A name and version has exactly one row, and a verifier must treat a second one as a hard error. Package bytes are still checked against both digests. This is in stark contrast to RSA 2048 falling, or to a new post-quantum signer falling. Those events call for an emergency schedule.

Rehearse both the verification and the regeneration, and have custodians run them from their own copies.

## Using the commons

| Task | How |
| --- | --- |
| Check a package you hold | Hash the file, search the repository for the digest. A match means nuget.org held those bytes |
| Find a package by name | Compute the name digest and search for it. Every row for that package matches |
| Find one version | Compute the name and version digest and search for it |
| Check a lock file | Search for each digest it lists |
| Verify your copy | Recompute the digests of each day file, each year index and the root, and compare with the root you trust. Check the date in the root as well as its signature: a root more than a day or two old is stale |
| Confirm nothing changed since an old root | Walk the previous-root links forward from it |
| Mirror it | Clone the repository and pull daily |
| Accept package bytes from an untrusted source | Hash them and find the row |

All of these need only a git client and a hash tool. None needs a NuGet client, an account or a connection to nuget.org.

Mirroring by users and partners is encouraged. Partners who hold a copy can state, from their own records, which root they held on a given day.

**Size.** A row is about 570 bytes. At ten million package versions the day files total roughly 5.7 GB before compression, and about half that as cloned. This size is accepted as the price of the second package digest. Putting the name digests in both families as well would bring it to about 8 GB for no added protection. A reader who needs less can fetch recent years only.

## Removals and algorithm events

**Nothing is removed from the commons, and we believe this shape is unlikely to be subject to a removal claim.** A row holds digests and a version number. It names no package and carries no content.

Our main claim is practical: a search for `Contoso` on GitHub will never flag this repository because of a package name. Someone who already knows a name can compute its digest and search for that, so it is possible to find the rows for `Contoso`. It is not possible to read `Contoso` out of the files.

We have done due diligence on this. We looked for takedown requests made against a trademark, or any other name, encoded as a hash, and we are not aware of any.

The contrast is a record with names in clear text. In [golang/go#78279](https://github.com/golang/go/issues/78279), a module owner asked for a module to be removed from Go’s proxy, its checksum database and its documentation site. Go removed the documentation page, called the proxy and the checksum database a more complicated matter and took the rest to private email. The commons is designed so that such a request has nothing to point at. When a package’s bytes are withdrawn from nuget.org, its row stays.

**The version is an accepted risk.** It is the one field in clear text, and a prerelease label is chosen by the publisher, so it is the only place a word could appear in the commons. Two cases follow, and they are not equal.

- **The trademark owner used their own mark in a version number.** That is likely to be viewed as poor stewardship of the asset they are trying to assert, and a weak basis for a removal request.
- **Someone other than the owner used the mark in a version number.** That would be a strong case. We accept this risk: it is the narrow exposure the commons carries.

**Algorithm events**

| Event | Effect on the commons | Action |
| --- | --- | --- |
| SHA-2 falls | Field 1 and the name digests stop being evidence. Field 2 and the SHA3-512 chain still prove package bytes | Verify with field 2. Generate SHA3-512 name digests when convenient |
| SHA-3 falls | Field 2 stops being evidence. Field 1 and the SHA-512 chain still prove package bytes | Add a third family as a separate set of files |
| A signature algorithm falls | None. The chain does not depend on signatures | Stop publishing that signature. Sign past roots with a replacement |
| Both hash families fall together | Nothing protects | None. This is the stated limit, and no design could do better |

A commons in another hash family is a separate set of files with its own root. Existing day files are never rewritten.

Adding columns to the existing files was considered and rejected. It would change the bytes of every day file and every digest above them, so a root held by a custodian would no longer match anything.

## Open questions

- [ ] **Which post-quantum algorithms** sign the root, and in what signature file format?
- [ ] **Backfill by creation date.** Does nuget.org hold a reliable creation date for every package, including the oldest?
- [ ] **Time of the daily commit.** How long after midnight UTC, and what happens after a missed day?
- [ ] **Where a generated SHA3-512 commons lives.** A second repository, or a directory in this one, and whether it is published ahead of need.
- [ ] **Git hosting limits.** File count and repository size limits on GitHub, and on the hosts partners would use for their copies.

* [ ] **Legal review of the removal claim.** Our due diligence found no takedown request against a hashed name. That is an absence of known requests, and the conclusion drawn from it has not been reviewed by counsel.

- [ ] **Scope of the proof of concept.** Every version of the 1,200 packages, or a capped number of versions each? Where it is published, and whether its root is signed with the real algorithms or with test keys.

## References

These are the public documents this specification leans on. Its statements have not been checked against them line by line.

| Document | Bears on |
| --- | --- |
| [SHA-256 git repositories, public preview](https://blog.github.com/changelog/2026-12-03-sha-256-git-repositories-are-now-in-public-preview/), GitHub | The repository’s object format |
| [SHA-2](https://en.wikipedia.org/wiki/SHA-2) and [SHA-3](https://en.wikipedia.org/wiki/SHA-3) | The two hash families |
| [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), NIST | A post-quantum signature candidate for the root |
| [golang/go#78279](https://github.com/golang/go/issues/78279) | Why names are hashed: a removal request against a record with clear-text names |
| [Go modules reference: go.sum files](https://go.dev/ref/mod#go-sum-files) | Go’s nearest analog, checksums checked in across an ecosystem |
| [Rust: verification and mirroring](https://goals.rust-lang.org/2025h1/verification-and-mirroring.html) | A registry that leaned on a git repository as its record |
