using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using NuGet.Versioning;

namespace NuGetChecksumCommons;

// One package version in a day file: its package key, archive size and digests, and the digests of its
// files.sum, or none when a files.sum can't be made for it.
internal sealed record DayEntry(string Key, long Size, string Sha512, string Sha3_512,
    string? FilesSumSha512, string? FilesSumSha3_512)
{
    public bool HasFilesSum => FilesSumSha512 is not null;
}

// The two spine lines: `spine sha3-512:<d>` then `spine sha512:<d>`.
internal readonly record struct Spine(string Sha3_512, string Sha512)
{
    public string Text => $"spine sha3-512:{Sha3_512}\nspine sha512:{Sha512}\n";
}

// A day file: its bytes up to the spine lines (the contract line and the package lines), its packages and its spine.
internal sealed record DayFile(byte[] Body, DayEntry[] Entries, Spine Spine);

// The commons line format. Every file has one valid encoding: a reader rejects anything a writer would not write.
internal static class Format
{
    public const string DayContract = "# nuget-commons-day/v1";
    public const string RootContract = "# nuget-commons-root/v1";
    public const string FilesSumPath = "files.sum";

    // The origin of the proof of concept's log, which the genesis spine lines are made from.
    public const string Origin = "log.tegun.org";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // The SHA-512 of the lowercased ID, one space and the lowercased normalized version.
    public static string PackageKey(PackageIdentity identity) =>
        Convert.ToHexStringLower(SHA512.HashData(StrictUtf8.GetBytes($"{identity.Id} {identity.Version}")));

    // ---- Writers ----

    public static Spine GenesisSpine(string origin)
    {
        DualHash hash = Hashing.Compute(StrictUtf8.GetBytes(origin));
        return new(hash.Sha3_512, hash.Sha512);
    }

    public static byte[] GenesisBytes(string origin) => StrictUtf8.GetBytes(DayContract + "\n" + GenesisSpine(origin).Text);

    // The contract line and the package lines, sorted by package key.
    public static byte[] DayBody(IEnumerable<DayEntry> entries)
    {
        StringBuilder text = new(DayContract + "\n");
        foreach (DayEntry e in entries.OrderBy(e => e.Key, StringComparer.Ordinal))
        {
            string target = $"sha512:{e.Key}";
            text.Append($"{target} size:{e.Size.ToString(CultureInfo.InvariantCulture)}\n");
            text.Append($"{target} sha3-512:{e.Sha3_512}\n");
            text.Append($"{target} sha512:{e.Sha512}\n");
            if (e.HasFilesSum)
            {
                text.Append($"{target}/{FilesSumPath} sha3-512:{e.FilesSumSha3_512}\n");
                text.Append($"{target}/{FilesSumPath} sha512:{e.FilesSumSha512}\n");
            }
            else
                text.Append($"{target}/{FilesSumPath} none\n");
        }
        return StrictUtf8.GetBytes(text.ToString());
    }

    // Both spine hashes are over the day before's spine lines, then this day's file up to its own spine lines.
    public static Spine NextSpine(Spine previous, ReadOnlySpan<byte> body)
    {
        byte[] input = [.. StrictUtf8.GetBytes(previous.Text), .. body];
        DualHash hash = Hashing.Compute(input);
        return new(hash.Sha3_512, hash.Sha512);
    }

    public static byte[] DayBytes(IEnumerable<DayEntry> entries, Spine previous, out Spine spine)
    {
        byte[] body = DayBody(entries);
        spine = NextSpine(previous, body);
        return [.. body, .. StrictUtf8.GetBytes(spine.Text)];
    }

    public static byte[] RootBytes(DateOnly date, Spine spine) =>
        StrictUtf8.GetBytes($"{RootContract}\ndate:{Hashing.Date(date)}\n{spine.Text}");

    // ---- Readers ----

    // UTF-8 text with LF endings and a final LF, whose first line is exactly the contract name.
    // Returns the data lines. Rejects a BOM, CR, other control characters, blank lines and comment lines.
    public static string[] ReadLines(byte[] bytes, string contract, string location)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            throw new FormatException($"{location}: starts with a byte order mark");
        if (bytes.Length == 0 || bytes[^1] != '\n')
            throw new FormatException($"{location}: does not end with LF");
        if (Array.IndexOf(bytes, (byte)'\r') >= 0)
            throw new FormatException($"{location}: contains CR; lines end with LF only");
        if (bytes.Any(b => b is (< 0x20 and not (byte)'\n') or 0x7F))
            throw new FormatException($"{location}: contains a control character");
        string text;
        try { text = StrictUtf8.GetString(bytes, 0, bytes.Length - 1); }
        catch (DecoderFallbackException) { throw new FormatException($"{location}: is not valid UTF-8"); }

        string[] lines = text.Split('\n');
        if (lines[0] != contract)
            throw new FormatException($"{location}:1: first line must be exactly \"{contract}\"");
        for (int i = 1; i < lines.Length; i++)
        {
            if (lines[i].Length == 0)
                throw new FormatException($"{location}:{i + 1}: blank line");
            if (lines[i][0] == '#')
                throw new FormatException($"{location}:{i + 1}: comment line after the first line");
        }
        return lines[1..];
    }

    // A day file: the contract line, the package lines, then the two spine lines. A package has its size, its
    // sha3-512 and sha512 lines, then either its two files.sum digest lines or one `files.sum none` line.
    public static DayFile ReadDay(byte[] bytes, string location)
    {
        string[] lines = ReadLines(bytes, DayContract, location);
        if (lines.Length < 2)
            throw new FormatException($"{location}: missing spine line; a day file ends with its two spine lines");
        Spine spine = ReadSpine(lines[^2..], location, lines.Length);

        // Each line: (package key, files.sum?, key, value).
        List<(string Key, bool FilesSum, string Name, string Value)> parsed = [];
        for (int i = 0; i < lines.Length - 2; i++)
        {
            string where = $"{location}:{i + 2}";
            string[] fields = lines[i].Split(' ');
            if (fields.Length != 2 || fields.Any(f => f.Length == 0))
                throw new FormatException($"{where}: expected a target and a value separated by single spaces");
            if (fields[0] == "spine")
                throw new FormatException($"{where}: spine lines come last, after every package line");
            string target = fields[0];
            bool filesSum = target.EndsWith("/" + FilesSumPath, StringComparison.Ordinal);
            string key = filesSum ? target[..^(FilesSumPath.Length + 1)] : target;
            if (!key.StartsWith("sha512:", StringComparison.Ordinal) || !IsDigest(key[7..]))
                throw new FormatException($"{where}: the target must be sha512: and a 128 lower-case hex package key, or that and /files.sum");
            if (fields[1] == "none")
            {
                if (!filesSum)
                    throw new FormatException($"{where}: only the files.sum target can be none");
                parsed.Add((key[7..], true, "none", ""));
                continue;
            }
            (string name, string value) = ParseValue(fields[1], where);
            if (filesSum && name == "size")
                throw new FormatException($"{where}: size is not a fact recorded for files.sum");
            parsed.Add((key[7..], filesSum, name, value));
        }

        (bool, string)[] full = [(false, "size"), (false, "sha3-512"), (false, "sha512"), (true, "sha3-512"), (true, "sha512")];
        (bool, string)[] none = [(false, "size"), (false, "sha3-512"), (false, "sha512"), (true, "none")];
        List<DayEntry> entries = [];
        for (int i = 0; i < parsed.Count;)
        {
            int start = i;
            string key = parsed[i].Key;
            while (i < parsed.Count && parsed[i].Key == key)
                i++;
            var group = parsed.GetRange(start, i - start);
            (bool, string)[] shape = [.. group.Select(l => (l.FilesSum, l.Name))];
            string where = $"{location}:{start + 2}";
            if (entries.Count > 0 && string.CompareOrdinal(entries[^1].Key, key) >= 0)
                throw new FormatException($"{where}: package is out of order or duplicated");
            if (!shape.SequenceEqual(full) && !shape.SequenceEqual(none))
            {
                bool reordered = shape.Order().SequenceEqual(full.Order()) || shape.Order().SequenceEqual(none.Order());
                throw new FormatException(reordered
                    ? $"{where}: lines are out of order; a package's lines are size, sha3-512, sha512, then its files.sum lines"
                    : $"{where}: a package has five lines, or four with files.sum none");
            }
            string Value(string name, bool filesSum) => group.Single(l => l.Name == name && l.FilesSum == filesSum).Value;
            entries.Add(new(key, long.Parse(Value("size", false), CultureInfo.InvariantCulture),
                Value("sha512", false), Value("sha3-512", false),
                shape.Length == 5 ? Value("sha512", true) : null, shape.Length == 5 ? Value("sha3-512", true) : null));
        }

        byte[] body = bytes[..^StrictUtf8.GetByteCount(spine.Text)];
        if (!DayBody(entries).AsSpan().SequenceEqual(body))
            throw new FormatException($"{location}: not in the one valid form");
        return new(body, [.. entries], spine);
    }

    private static Spine ReadSpine(string[] lines, string location, int count)
    {
        string Value(string line, string expected, int number)
        {
            string prefix = $"spine {expected}:";
            if (!line.StartsWith(prefix, StringComparison.Ordinal))
                throw new FormatException($"{location}:{number}: missing spine line; expected spine {expected} here");
            string value = line[prefix.Length..];
            if (!IsDigest(value))
                throw new FormatException($"{location}:{number}: {expected} must be 128 lower-case hex characters");
            return value;
        }
        return new(Value(lines[0], "sha3-512", count), Value(lines[1], "sha512", count + 1));
    }

    // genesis.txt: the contract line and the spine lines made from the origin.
    public static Spine ReadGenesis(byte[] bytes, string location)
    {
        string[] lines = ReadLines(bytes, DayContract, location);
        if (lines.Length != 2)
            throw new FormatException($"{location}: genesis is the contract line and two spine lines");
        return ReadSpine(lines, location, 2);
    }

    // `key:data`. size is base 10 with no sign or leading zeros; digests are 128 lower-case hex characters.
    public static (string Key, string Value) ParseValue(string field, string location)
    {
        int colon = field.IndexOf(':');
        if (colon <= 0)
            throw new FormatException($"{location}: expected key:value");
        string key = field[..colon], value = field[(colon + 1)..];
        switch (key)
        {
            case "size":
                if (value.Length == 0 || value.Length > 19 || !value.All(char.IsAsciiDigit) ||
                    (value.Length > 1 && value[0] == '0') || !long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                    throw new FormatException($"{location}: size must be a base-10 whole number with no sign or leading zeros");
                break;
            case "sha512":
            case "sha3-512":
                if (!IsDigest(value))
                    throw new FormatException($"{location}: {key} must be 128 lower-case hex characters");
                break;
            default:
                throw new FormatException($"{location}: unknown key {key}");
        }
        return (key, value);
    }

    // The root: its contract line, a date line, and the two spine lines of that day.
    public static (DateOnly Date, Spine Spine) ReadRoot(byte[] bytes, string location)
    {
        string[] lines = ReadLines(bytes, RootContract, location);
        if (lines.Length != 3 || !lines[0].StartsWith("date:", StringComparison.Ordinal) ||
            !DateOnly.TryParseExact(lines[0][5..], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly date))
            throw new FormatException($"{location}: a root is its contract line, date:YYYY-MM-DD and two spine lines");
        Spine spine = ReadSpine(lines[1..], location, 3);
        if (!RootBytes(date, spine).AsSpan().SequenceEqual(bytes))
            throw new FormatException($"{location}: not in the one valid form");
        return (date, spine);
    }

    public static bool IsDigest(string value) =>
        value.Length == 128 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
