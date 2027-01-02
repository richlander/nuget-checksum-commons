#!/usr/bin/env python3
"""Verify the checksum commons using the Python standard library and OpenSSL.

Usage: verify.py [--keys DIR] | --package ARCHIVE...   (run from the repository root; DIR defaults to keys/test)

The chain is checked from genesis.txt through every day file: each day's spine lines are the hashes of
the day before's spine lines followed by this day's file up to its own spine lines. Each root must carry
the spine lines of its day and be signed.

With --package, each archive's ID and version are read from its nuspec, its files.sum is rebuilt from
the archive by the nuget-checksum/v1 rules, and its lines must equal the lines in the commons.
"""

import hashlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile

SIGNERS = ("ml-dsa-87", "slh-dsa-shake-256s", "rsa-3072")
DAY, ROOT = "# nuget-commons-day/v1", "# nuget-commons-root/v1"
ORIGIN = "log.tegun.org"
CHECKSUM = "# nuget-checksum/v1"
HEX = re.compile(r"[0-9a-f]{128}")
SIZE = re.compile(r"0|[1-9][0-9]{0,18}")
# A package's lines as (files.sum?, key), in order: five lines, or four with files.sum none.
FULL = ((False, "size"), (False, "sha3-512"), (False, "sha512"), (True, "sha3-512"), (True, "sha512"))
NONE = ((False, "size"), (False, "sha3-512"), (False, "sha512"), (True, "none"))


def fail(path, message):
    raise ValueError(f"{path}: {message}")


def digests(data):
    return {"sha3-512": hashlib.sha3_512(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest()}


def read_lines(path, contract, raw=None):
    """UTF-8, LF only, final LF, first line exactly the contract, no blank or comment lines."""
    raw = Path(path).read_bytes() if raw is None else raw
    if raw.startswith(b"\xef\xbb\xbf"):
        fail(path, "starts with a byte order mark")
    if not raw.endswith(b"\n"):
        fail(path, "does not end with LF")
    if b"\r" in raw:
        fail(path, "contains CR; lines end with LF only")
    if any(b < 0x20 and b != 0x0A or b == 0x7F for b in raw):
        fail(path, "contains a control character")
    try:
        lines = raw[:-1].decode("utf-8").split("\n")
    except UnicodeDecodeError:
        fail(path, "is not valid UTF-8")
    if lines[0] != contract:
        fail(f"{path}:1", f'first line must be exactly "{contract}"')
    for number, line in enumerate(lines[1:], 2):
        if not line:
            fail(f"{path}:{number}", "blank line")
        if line.startswith("#"):
            fail(f"{path}:{number}", "comment line after the first line")
    return raw, lines[1:]


def value(field, where):
    key, colon, data = field.partition(":")
    if not colon or not key:
        fail(where, "expected key:value")
    if key == "size":
        if not SIZE.fullmatch(data):
            fail(where, "size must be a base-10 whole number with no sign or leading zeros")
    elif key in ("sha512", "sha3-512"):
        if not HEX.fullmatch(data):
            fail(where, f"{key} must be 128 lower-case hex characters")
    else:
        fail(where, f"unknown key {key}")
    return key, data


def spine_lines(spine):
    return f"spine sha3-512:{spine[0]}\nspine sha512:{spine[1]}\n".encode()


def read_spine(path, lines, number):
    spine = []
    for line, expected, n in ((lines[0], "sha3-512", number), (lines[1], "sha512", number + 1)):
        prefix = f"spine {expected}:"
        if not line.startswith(prefix):
            fail(f"{path}:{n}", f"missing spine line; expected spine {expected} here")
        if not HEX.fullmatch(line[len(prefix):]):
            fail(f"{path}:{n}", f"{expected} must be 128 lower-case hex characters")
        spine.append(line[len(prefix):])
    return tuple(spine)


def day_body(entries):
    lines = [DAY]
    for key in sorted(entries):
        size, sha3, sha512, files = entries[key]
        target = f"sha512:{key}"
        lines += [f"{target} size:{size}", f"{target} sha3-512:{sha3}", f"{target} sha512:{sha512}"]
        lines += [f"{target}/files.sum sha3-512:{files[0]}", f"{target}/files.sum sha512:{files[1]}"] if files else [f"{target}/files.sum none"]
    return ("\n".join(lines) + "\n").encode()


def read_day(path, raw=None):
    """Return (body, {package key: (size, sha3-512, sha512, files.sum digests or None)}, spine)."""
    raw, lines = read_lines(path, DAY, raw)
    if len(lines) < 2:
        fail(path, "missing spine line; a day file ends with its two spine lines")
    spine = read_spine(path, lines[-2:], len(lines))
    parsed = []
    for number, line in enumerate(lines[:-2], 2):
        where = f"{path}:{number}"
        fields = line.split(" ")
        if len(fields) != 2 or not all(fields):
            fail(where, "expected a target and a value separated by single spaces")
        if fields[0] == "spine":
            fail(where, "spine lines come last, after every package line")
        target = fields[0]
        files = target.endswith("/files.sum")
        key = target[:-len("/files.sum")] if files else target
        if not key.startswith("sha512:") or not HEX.fullmatch(key[7:]):
            fail(where, "the target must be sha512: and a 128 lower-case hex package key, or that and /files.sum")
        if fields[1] == "none":
            if not files:
                fail(where, "only the files.sum target can be none")
            parsed.append((key[7:], True, "none", ""))
            continue
        name, data = value(fields[1], where)
        if files and name == "size":
            fail(where, "size is not a fact recorded for files.sum")
        parsed.append((key[7:], files, name, data))

    entries, previous, i = {}, None, 0
    while i < len(parsed):
        start, key = i, parsed[i][0]
        while i < len(parsed) and parsed[i][0] == key:
            i += 1
        group = parsed[start:i]
        shape = tuple((files, name) for _, files, name, _ in group)
        where = f"{path}:{start + 2}"
        if previous is not None and previous >= key:
            fail(where, "package is out of order or duplicated")
        if shape not in (FULL, NONE):
            if sorted(shape) in (sorted(FULL), sorted(NONE)):
                fail(where, "lines are out of order; a package's lines are size, sha3-512, sha512, then its files.sum lines")
            fail(where, "a package has five lines, or four with files.sum none")
        values = {(files, name): data for _, files, name, data in group}
        files_sum = (values[(True, "sha3-512")], values[(True, "sha512")]) if shape == FULL else None
        entries[key] = (values[(False, "size")], values[(False, "sha3-512")], values[(False, "sha512")], files_sum)
        previous = key
    body = raw[:-len(spine_lines(spine))]
    if body != day_body(entries):
        fail(path, "not in the one valid form")
    return body, entries, spine


def next_spine(previous, body):
    d = digests(spine_lines(previous) + body)
    return d["sha3-512"], d["sha512"]


def read_root(path):
    raw, lines = read_lines(path, ROOT)
    if len(lines) != 3 or not re.fullmatch(r"date:[0-9]{4}-[0-9]{2}-[0-9]{2}", lines[0]):
        fail(path, "a root is its contract line, date:YYYY-MM-DD and two spine lines")
    spine = read_spine(path, lines[1:], 3)
    when = date.fromisoformat(lines[0][5:])
    if raw != f"{ROOT}\ndate:{when.isoformat()}\n".encode() + spine_lines(spine):
        fail(path, "not in the one valid form")
    return raw, when, spine


def verify_signatures(root, keys):
    for signer in SIGNERS:
        public = keys / f"{signer}.pem"
        signature = root.with_name(root.name + f".sig-{signer}")
        if signer == "rsa-3072":
            command = ["openssl", "dgst", "-sha384", "-verify", str(public), "-signature", str(signature), str(root)]
        else:
            command = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public), "-sigfile", str(signature), "-in", str(root)]
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if result.returncode != 0:
            fail(signature, "signature does not verify")


def day_files():
    return sorted(Path(".").glob("[0-9][0-9][0-9][0-9]/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].txt"))


def verify(keys):
    genesis = Path("genesis.txt")
    raw, lines = read_lines(genesis, DAY)
    if len(lines) != 2:
        fail(genesis, "genesis is the contract line and two spine lines")
    origin = digests(ORIGIN.encode("utf-8"))
    spine = read_spine(genesis, lines, 2)
    if spine != (origin["sha3-512"], origin["sha512"]):
        fail(genesis, f"genesis spine lines are not the hashes of the origin {ORIGIN}")

    roots = sorted(Path("roots").glob("[0-9][0-9][0-9][0-9]/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].txt"))
    if not roots:
        fail("roots", "no roots found")
    first_root, latest = date.fromisoformat(roots[0].stem), date.fromisoformat(roots[-1].stem)
    if len(roots) != (latest - first_root).days + 1:
        fail("roots", "roots must cover every day from the first root through the latest root")
    latest_raw, when, latest_spine = read_root(Path("root.txt"))
    if when != latest or latest_raw != roots[-1].read_bytes():
        fail("root.txt", "is not a copy of the latest archived root")
    verify_signatures(Path("root.txt"), keys)

    days = day_files()
    if not days:
        fail(".", "no day files found")
    first = date.fromisoformat(days[0].stem)
    if days[-1].stem != latest.isoformat() or len(days) != (latest - first).days + 1:
        fail(".", "day files must cover every day from the first day through the latest root")

    keys_seen, package_digests, total, no_files_sum = set(), set(), 0, 0
    for day_file in days:
        day = date.fromisoformat(day_file.stem)
        if day_file != Path(f"{day.year:04d}/{day.isoformat()}.txt"):
            fail(day_file, "day file is not stored under its dated path")
        body, entries, file_spine = read_day(day_file)
        if next_spine(spine, body) != file_spine:
            fail(day_file, "spine lines do not match the day before's spine lines and this file")
        spine = file_spine
        for key, values in entries.items():
            if key in keys_seen:
                fail(day_file, f"package key sha512:{key} is already in an earlier day")
            if values[2] in package_digests:
                fail(day_file, "package SHA-512 already identifies another package version")
            keys_seen.add(key)
            package_digests.add(values[2])
            total += 1
            no_files_sum += values[3] is None
        if day >= first_root:
            root = Path(f"roots/{day.year:04d}/{day.isoformat()}.txt")
            raw_root, root_day, root_spine = read_root(root)
            if root_day != day or root_spine != spine:
                fail(root, f"root does not carry the spine lines of {day_file}")
            verify_signatures(root, keys)
    if spine != latest_spine:
        fail("root.txt", "spine lines do not match the latest day")
    for signer in SIGNERS:
        if Path(f"root.txt.sig-{signer}").read_bytes() != roots[-1].with_name(roots[-1].name + f".sig-{signer}").read_bytes():
            fail(f"root.txt.sig-{signer}", "does not match the latest root's signature")
    if latest < datetime.now(timezone.utc).date() - timedelta(days=2):
        print(f"WARNING: root date {latest} is stale", file=sys.stderr)
    print(f"Verified the chain from genesis through {len(days)} days, {first} through {latest}: {total} package versions "
          f"({no_files_sum} with files.sum none); {len(roots)} roots from {first_root}; signatures checked with {keys}")


# ---- Rebuilding files.sum from an archive ----

def normalize_version(text):
    """NuGet's normalized version, lowercased: drop build metadata, leading zeros and a zero revision."""
    core, _, _ = text.strip().partition("+")
    numbers, dash, prerelease = core.partition("-")
    parts = [int(p) for p in numbers.split(".")]
    if not 1 <= len(parts) <= 4:
        raise ValueError(f"invalid version {text!r}")
    parts += [0] * (3 - len(parts))
    normalized = ".".join(str(p) for p in parts[:3]) + (f".{parts[3]}" if len(parts) == 4 and parts[3] else "")
    return (normalized + (dash + prerelease if dash else "")).lower()


def files_sum(archive, package_id, version):
    """The detached files.sum: size, sha3-512 and sha512 per file entry, named as in the archive, in byte order."""
    lines, seen, folded = [], {}, set()
    with ZipFile(archive) as z:
        for info in z.infolist():
            name = info.orig_filename
            if not info.flag_bits & 0x800 and not name.isascii():
                raise ValueError(f"{archive}: an entry name without the UTF-8 flag is not ASCII")
            if name.endswith("/") or name == "files.sum":
                continue
            if (not name or name.startswith("/") or ".." in name.split("/")
                    or any(c in name for c in "\r\n\0")):
                raise ValueError(f"{archive}: unexpected entry name {name!r}")
            data = z.read(info)
            d = digests(data)
            target = f"{package_id} {version}/{name}"
            group = [f"{target} size:{len(data)}", f"{target} sha3-512:{d['sha3-512']}",
                     f"{target} sha512:{d['sha512']}"]
            # A name listed more than once with identical bytes is one file and is listed once.
            if name in seen:
                if seen[name] != group:
                    raise ValueError(f"{archive}: entry {name} is listed twice with different bytes")
                continue
            lowered = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)
            if lowered in folded:
                raise ValueError(f"{archive}: entry {name} differs from another only by ASCII case")
            seen[name] = group
            folded.add(lowered)
            lines.append((name.encode("utf-8"), group))
    body = [line for _, group in sorted(lines) for line in group]
    return ("\n".join([CHECKSUM] + body) + "\n").encode("utf-8")


def nuspec_identity(archive):
    with ZipFile(archive) as z:
        [name] = [n for n in z.namelist() if "/" not in n and n.lower().endswith(".nuspec")]
        metadata = ET.fromstring(z.read(name)).find("{*}metadata")
        return metadata.findtext("{*}id").lower(), normalize_version(metadata.findtext("{*}version"))


def check_packages(archives):
    commons = {}
    for day_file in day_files():
        for key, values in read_day(day_file)[1].items():
            commons[key] = (day_file, values)
    failures = 0
    for archive in archives:
        package_id, version = nuspec_identity(archive)
        data = Path(archive).read_bytes()
        try:
            f = digests(files_sum(archive, package_id, version))
            listing = (f["sha3-512"], f["sha512"])
        except ValueError:
            listing = None
        a = digests(data)
        rebuilt = (str(len(data)), a["sha3-512"], a["sha512"], listing)
        key = hashlib.sha512(f"{package_id} {version}".encode("utf-8")).hexdigest()
        found = commons.get(key)
        if found is None:
            print(f"NOT IN COMMONS {package_id} {version} ({archive})")
            failures += 1
        elif found[1] != rebuilt:
            print(f"MISMATCH {package_id} {version}: {found[0]} has different values")
            failures += 1
    print(f"Checked {len(archives)} archives against the commons: {len(archives) - failures} match, {failures} do not")
    return failures == 0


if __name__ == "__main__":
    arguments = sys.argv[1:]
    try:
        if arguments[:1] == ["--package"] and len(arguments) > 1:
            sys.exit(0 if check_packages(arguments[1:]) else 2)
        if arguments not in ([],) and (len(arguments) != 2 or arguments[0] != "--keys"):
            print(__doc__.strip().splitlines()[2], file=sys.stderr)
            sys.exit(2)
        verify(Path(arguments[1]) if arguments else Path("keys/test"))
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
