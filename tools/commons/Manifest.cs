using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace NuGetChecksumCommons;

internal sealed record ManifestCheck(int Days, int Versions, int Roots, int NoFilesSum, DateOnly First, DateOnly FirstRoot, DateOnly Last);

// Builds and verifies the commons: genesis.txt, one day file per UTC day chained by its spine lines, and a
// signed root for each day from the first root on. All paths are at the top of the repository.
internal static class Manifest
{
    internal const string GenesisPath = "genesis.txt";
    internal const string LatestRoot = "root.txt";
    internal const string RootsDirectory = "roots";
    internal const string SignatureReportPath = "reports/signature-failures.tsv";
    private const string SignatureReportHeader = "checked\tday\tpackage key\treason";
    private static readonly Regex DayPathPattern = new(@"^[0-9]{4}/[0-9]{4}-[0-9]{2}-[0-9]{2}\.txt$", RegexOptions.CultureInvariant);

    public static async Task Build(Inventory inventory, bool commit)
    {
        if (commit && Directory.Exists(".git") && await Git("rev-parse", "--show-object-format") != "sha256")
            throw new InvalidOperationException("The publishing repository must use Git's SHA-256 object format.");

        // Published days never change; once a root exists the builder only appends.
        if (ReadRootPaths().Count > 0)
        {
            await Append(inventory, commit);
            return;
        }

        if (commit)
            await EnsurePublishWorktree();

        Dictionary<string, string> sha512Owners = new(StringComparer.Ordinal);
        Dictionary<DateOnly, List<DayEntry>> byDay = [];
        int recorded = 0;
        foreach (PackageVersion version in inventory.Versions)
        {
            if (Entry(version, sha512Owners) is not DayEntry entry)
                continue;
            DateOnly day = CreatedDay(version);
            if (!byDay.TryGetValue(day, out List<DayEntry>? entries))
                byDay.Add(day, entries = []);
            entries.Add(entry);
            recorded++;
        }

        // One chain from genesis through every day; the first root is signed after the whole archive is loaded.
        DateOnly first = inventory.First, through = inventory.Through;
        WriteImmutable(GenesisPath, Format.GenesisBytes(Format.Origin));
        Spine spine = Format.GenesisSpine(Format.Origin);
        for (DateOnly day = first; day <= through; day = day.AddDays(1))
            spine = AddDay(day, byDay.GetValueOrDefault(day, []), spine);
        await WriteRoot(through, Format.RootBytes(through, spine));
        WriteSignatureReport(inventory.Versions.ToDictionary(v => v.Identity, CreatedDay));
        if (commit)
        {
            await Git(["add", "--", GenesisPath, .. YearDirectories(first, through), RootsDirectory,
                .. LatestRootPaths(), .. ReportPaths()]);
            await Git("commit", "-m",
                $"Add the commons from genesis through {Hashing.Date(through)}, with its first root");
            Console.WriteLine($"Committed the first root {Hashing.Date(through)}");
        }

        Console.WriteLine($"Built genesis and {Hashing.Date(first)} through {Hashing.Date(through)}: " +
            $"{recorded:N0} package versions, first root {Hashing.Date(through)}");
    }

    // Adds the days after the latest root through the inventory's last day, one root (and, when publishing,
    // one commit) per day. A version not yet recorded goes in the day it was created, or in the first new
    // day when that day is already published.
    private static async Task Append(Inventory inventory, bool commit)
    {
        if (commit && (await Git(["status", "--porcelain=v1", "--untracked-files=all", "--", .. DataPaths()])).Length > 0)
            throw new InvalidOperationException("Refusing to publish: the commons has uncommitted changes.");

        ManifestCheck published = await Verify();
        DateOnly firstNew = published.Last.AddDays(1);
        if (inventory.Through < firstNew)
        {
            Console.WriteLine($"Published through {Hashing.Date(published.Last)}; nothing to add through {Hashing.Date(inventory.Through)}.");
            return;
        }

        Recorded recorded = ReadRecorded();
        var fresh = inventory.Versions
            .Where(v => CreatedDay(v) <= inventory.Through && !recorded.Keys.Contains(Format.PackageKey(v.Identity)))
            .Select(v => (Version: v, Day: CreatedDay(v) < firstNew ? firstNew : CreatedDay(v)))
            .ToArray();
        Dictionary<DateOnly, List<DayEntry>> byDay = [];
        foreach ((PackageVersion version, DateOnly day) in fresh)
        {
            if (Entry(version, recorded.Sha512Owners) is not DayEntry entry)
                continue;
            if (!byDay.TryGetValue(day, out List<DayEntry>? entries))
                byDay.Add(day, entries = []);
            entries.Add(entry);
        }

        Spine spine = Format.ReadDay(File.ReadAllBytes(DayPath(published.Last)), DayPath(published.Last)).Spine;
        for (DateOnly day = firstNew; day <= inventory.Through; day = day.AddDays(1))
        {
            List<DayEntry> entries = byDay.GetValueOrDefault(day, []);
            spine = AddDay(day, entries, spine);
            await WriteRoot(day, Format.RootBytes(day, spine));
            bool reported = WriteSignatureReport(fresh.ToDictionary(f => f.Version.Identity, f => f.Day), day);

            int late = fresh.Count(f => f.Day == day && CreatedDay(f.Version) < day && byDay.GetValueOrDefault(day, []).Count > 0);
            Console.WriteLine($"{Hashing.Date(day)}: {entries.Count:N0} package versions ({late:N0} created on earlier days)");
            if (commit)
            {
                string rootPath = RootPath(day);
                await Git(["add", "--", DayPath(day), rootPath,
                    .. Signatures.Names.Select(name => Signatures.PathFor(rootPath, name)),
                    .. LatestRootPaths(), .. reported ? ReportPaths() : []]);
                await Git("commit", "-m", $"Add checksum root for {Hashing.Date(day)}");
            }
        }

        int missing = inventory.Versions.Count(v => !recorded.Keys.Contains(Format.PackageKey(v.Identity)) && !Fetch.HasDigest(v.Identity));
        if (missing > 0)
            Console.WriteLine($"{missing:N0} selected versions have no digest yet (the download failed) and are left for the next run.");
    }

    // The lines for a version, or null when its archive could not be downloaded; it is tried again on the next run.
    private static DayEntry? Entry(PackageVersion version, Dictionary<string, string> sha512Owners)
    {
        if (!Fetch.HasDigest(version.Identity))
        {
            Console.WriteLine($"No digest for {version.Id} {version.Version}; left for the next run");
            return null;
        }
        PackageDigest digest = Fetch.ReadDigest(version.Identity);
        if (digest.Bytes != version.Size || digest.Sha512Base64 != version.CatalogSha512)
            throw new FormatException($"{version.Id} {version.Version}: cache disagrees with catalog size or packageHash");
        string key = Format.PackageKey(version.Identity);
        AddUniquePackageSha512(sha512Owners, digest.Sha512, key);
        return new(key, digest.Bytes, digest.Sha512, digest.Sha3_512,
            digest.HasFilesSum ? digest.FilesSumSha512 : null, digest.HasFilesSum ? digest.FilesSumSha3_512 : null);
    }

    private static Spine AddDay(DateOnly day, List<DayEntry> entries, Spine previous)
    {
        WriteImmutable(DayPath(day), Format.DayBytes(entries, previous, out Spine spine));
        return spine;
    }

    // Writes (or re-checks) a day's archived root and its signatures, and makes it the latest root.
    private static async Task WriteRoot(DateOnly day, byte[] root)
    {
        string rootPath = RootPath(day);
        bool existed = File.Exists(rootPath);
        WriteImmutable(rootPath, root);
        if (existed)
            await Signatures.VerifyRoot(root, rootPath);
        else
            await Signatures.SignRoot(root, rootPath);
        File.WriteAllBytes(LatestRoot, root);
        foreach (string algorithm in Signatures.Names)
            CopyRootSignature(Signatures.PathFor(rootPath, algorithm), Signatures.PathFor(LatestRoot, algorithm));
    }

    // Signature verification failures, outside the chain: a result on one machine, on one day, with one set of
    // trusted roots. The package still has its lines. Rows are appended, one per package key, and never removed.
    // Returns whether the file changed.
    private static bool WriteSignatureReport(Dictionary<PackageIdentity, DateOnly> days, DateOnly? through = null)
    {
        List<string> rows = File.Exists(SignatureReportPath) ? [.. File.ReadAllLines(SignatureReportPath).Skip(1)] : [];
        HashSet<string> reported = [.. rows.Select(r => r.Split('\t')[2])];
        int before = rows.Count;
        foreach ((PackageIdentity identity, Fetch.ValidationFailure failure) in Fetch.ReadFailureRecords()
            .Where(f => f.Value.Stage == "signature").OrderBy(f => f.Key.Id, StringComparer.Ordinal).ThenBy(f => f.Key.Version, StringComparer.Ordinal))
        {
            string key = "sha512:" + Format.PackageKey(identity);
            if (!days.TryGetValue(identity, out DateOnly day) || (through is DateOnly last && day != last) || !Fetch.HasDigest(identity) || !reported.Add(key))
                continue;
            rows.Add($"{Hashing.Date(DateOnly.FromDateTime(failure.CheckedUtc.UtcDateTime))}\t{Hashing.Date(day)}\t{key}\t" +
                (failure.Codes.Length > 0 ? string.Join(',', failure.Codes) : failure.Stage));
        }
        if (File.Exists(SignatureReportPath) && rows.Count == before)
            return false;
        Directory.CreateDirectory(Path.GetDirectoryName(SignatureReportPath)!);
        File.WriteAllBytes(SignatureReportPath, Hashing.Utf8Lines([SignatureReportHeader, .. rows]));
        return true;
    }

    public static DateOnly LatestRootDate() => Format.ReadRoot(File.ReadAllBytes(LatestRoot), LatestRoot).Date;

    // What the commons already records: package keys, and which package each package SHA-512 belongs to.
    internal sealed record Recorded(HashSet<string> Keys, Dictionary<string, string> Sha512Owners);

    public static Recorded ReadRecorded()
    {
        HashSet<string> keys = new(StringComparer.Ordinal);
        Dictionary<string, string> owners = new(StringComparer.Ordinal);
        foreach ((_, string path) in ReadDayPaths())
        {
            foreach (DayEntry entry in Format.ReadDay(File.ReadAllBytes(path), path).Entries)
            {
                keys.Add(entry.Key);
                owners[entry.Sha512] = entry.Key;
            }
        }
        return new(keys, owners);
    }

    // Checks every file in the one valid form, the chain from genesis through the latest day, every root
    // against its day's spine lines, the root signatures, and that each package appears once.
    public static async Task<ManifestCheck> Verify()
    {
        if (!File.Exists(GenesisPath))
            throw new FormatException($"{GenesisPath}: missing");
        byte[] genesisBytes = File.ReadAllBytes(GenesisPath);
        Spine spine = Format.ReadGenesis(genesisBytes, GenesisPath);
        if (!genesisBytes.AsSpan().SequenceEqual(Format.GenesisBytes(Format.Origin)))
            throw new FormatException($"{GenesisPath}: genesis spine lines are not the hashes of the origin {Format.Origin}");

        (DateOnly latest, Spine latestSpine) = Format.ReadRoot(File.ReadAllBytes(LatestRoot), LatestRoot);
        SortedDictionary<DateOnly, string> roots = ReadRootPaths();
        if (roots.Count == 0 || roots.Keys.Last() != latest)
            throw new FormatException($"{LatestRoot}: latest date does not match the newest archived root");
        DateOnly firstRoot = roots.Keys.First();
        if (roots.Count != latest.DayNumber - firstRoot.DayNumber + 1)
            throw new FormatException($"Archived roots must cover every day from {Hashing.Date(firstRoot)} through {Hashing.Date(latest)}.");
        if (!File.ReadAllBytes(LatestRoot).AsSpan().SequenceEqual(File.ReadAllBytes(roots[latest])))
            throw new FormatException($"{LatestRoot}: is not a copy of {roots[latest]}");
        await Signatures.VerifyRoot(File.ReadAllBytes(LatestRoot), LatestRoot);

        (DateOnly Day, string Path)[] dayPaths = [.. ReadDayPaths()];
        if (dayPaths.Length == 0)
            throw new FormatException("No day files found.");
        DateOnly first = dayPaths[0].Day;
        if (dayPaths[^1].Day != latest || dayPaths.Length != latest.DayNumber - first.DayNumber + 1)
            throw new FormatException($"Day files must cover every day from {Hashing.Date(first)} through the latest root {Hashing.Date(latest)}.");

        Dictionary<string, string> owners = new(StringComparer.Ordinal);
        HashSet<string> keys = new(StringComparer.Ordinal);
        int versions = 0, noFilesSum = 0;
        foreach ((DateOnly day, string path) in dayPaths)
        {
            DayFile file = Format.ReadDay(File.ReadAllBytes(path), path);
            if (Format.NextSpine(spine, file.Body) != file.Spine)
                throw new FormatException($"{path}: spine lines do not match the day before's spine lines and this file");
            spine = file.Spine;
            foreach (DayEntry entry in file.Entries)
            {
                if (!keys.Add(entry.Key))
                    throw new FormatException($"{path}: package key sha512:{entry.Key} is already in an earlier day");
                AddUniquePackageSha512(owners, entry.Sha512, entry.Key);
                versions++;
                if (!entry.HasFilesSum)
                    noFilesSum++;
            }
            if (roots.TryGetValue(day, out string? rootPath))
            {
                byte[] root = File.ReadAllBytes(rootPath);
                if (!root.AsSpan().SequenceEqual(Format.RootBytes(day, spine)))
                    throw new FormatException($"{rootPath}: root does not carry the spine lines of {path}");
                await Signatures.VerifyRoot(root, rootPath);
            }
        }
        if (spine != latestSpine)
            throw new FormatException($"{LatestRoot}: spine lines do not match the latest day");

        return new(dayPaths.Length, versions, roots.Count, noFilesSum, first, firstRoot, latest);
    }

    public static IEnumerable<(DateOnly Day, DayEntry Entry)> Find(string id, string version)
    {
        string key = Format.PackageKey(PackageIdentity.Parse(id, version));
        foreach ((DateOnly day, string path) in ReadDayPaths())
        {
            foreach (DayEntry entry in Format.ReadDay(File.ReadAllBytes(path), path).Entries)
            {
                if (entry.Key == key)
                    yield return (day, entry);
            }
        }
    }

    internal static void EnsureUniquePackageSha512(IEnumerable<(string Identity, string Sha512)> digests)
    {
        Dictionary<string, string> owners = new(StringComparer.Ordinal);
        foreach ((string identity, string sha512) in digests)
            AddUniquePackageSha512(owners, sha512, identity);
    }

    private static void AddUniquePackageSha512(Dictionary<string, string> owners, string sha512, string identity)
    {
        if (owners.TryGetValue(sha512, out string? previous))
            throw new FormatException($"Package SHA-512 {sha512} is shared by {previous} and {identity}.");
        owners.Add(sha512, identity);
    }

    internal static bool IsGeneratedDataPath(string path)
    {
        string[] parts = path.Split('/');
        bool Signed(string file, string name) =>
            file == name || Signatures.Names.Any(algorithm => file == Signatures.PathFor(name, algorithm));
        return parts.Length switch
        {
            1 => parts[0] == GenesisPath || Signed(parts[0], LatestRoot),
            2 => path == SignatureReportPath || (IsYear(parts[0]) && IsDayFileName(parts[1], parts[0])),
            3 => parts[0] == RootsDirectory && IsYear(parts[1]) &&
                (IsDayFileName(parts[2], parts[1]) || Signatures.Names.Any(algorithm =>
                    parts[2].EndsWith(".txt.sig-" + algorithm, StringComparison.Ordinal) &&
                    IsDayFileName(parts[2][..^("sig-".Length + algorithm.Length + 1)], parts[1]))),
            _ => false
        };
    }

    private static bool IsDayFileName(string file, string year) =>
        file.EndsWith(".txt", StringComparison.Ordinal) &&
        DateOnly.TryParseExact(file[..^4], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly day) &&
        day.Year.ToString("0000", CultureInfo.InvariantCulture) == year;

    private static bool IsYear(string value) =>
        value.Length == 4 && value.All(char.IsAsciiDigit);

    private static DateOnly CreatedDay(PackageVersion version) => DateOnly.FromDateTime(version.Created.UtcDateTime);

    private static async Task EnsurePublishWorktree()
    {
        string[] changes = (await Git("status", "--porcelain=v1", "--untracked-files=all"))
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        foreach (string change in changes)
        {
            if (change.Length < 4 || change[..3] is not ("?? " or " M ") ||
                !IsGeneratedDataPath(change[3..]))
            {
                throw new InvalidOperationException(
                    $"Refusing to publish with unrelated worktree changes: {change}");
            }
        }
    }


    private static void WriteImmutable(string path, byte[] bytes)
    {
        if (Path.GetDirectoryName(path) is { Length: > 0 } directory)
            Directory.CreateDirectory(directory);
        if (File.Exists(path))
        {
            if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes))
                throw new FormatException($"{path}: refusing to rewrite immutable data");
            return;
        }

        File.WriteAllBytes(path, bytes);
    }

    private static void CopyRootSignature(string source, string destination)
    {
        byte[] signature = File.ReadAllBytes(source);
        File.WriteAllBytes(destination, signature);
        if (!File.ReadAllBytes(destination).AsSpan().SequenceEqual(signature))
            throw new FormatException($"{destination}: signature copy differs from {source}");
    }

    private static SortedDictionary<DateOnly, string> ReadRootPaths()
    {
        SortedDictionary<DateOnly, string> roots = [];
        if (!Directory.Exists(RootsDirectory))
            return roots;
        foreach (string path in Directory.EnumerateFiles(RootsDirectory, "*.txt", SearchOption.AllDirectories))
        {
            string relative = path.Replace('\\', '/');
            (DateOnly day, _) = Format.ReadRoot(File.ReadAllBytes(path), relative);
            if (relative != RootPath(day))
                throw new FormatException($"{relative}: root is not stored under its dated path");
            roots.Add(day, relative);
        }
        return roots;
    }

    private static IEnumerable<(DateOnly Day, string Path)> ReadDayPaths()
    {
        foreach (string directory in Directory.EnumerateDirectories(".").Select(Path.GetFileName).Where(d => d is not null && IsYear(d)).Order(StringComparer.Ordinal)!)
        {
            foreach (string path in Directory.EnumerateFiles(directory!, "*.txt").Select(p => p.Replace('\\', '/')).Order(StringComparer.Ordinal))
            {
                if (!DayPathPattern.IsMatch(path) || !IsDayFileName(Path.GetFileName(path), directory!))
                    throw new FormatException($"{path}: unexpected file in a year directory");
                yield return (DateOnly.ParseExact(Path.GetFileNameWithoutExtension(path), "yyyy-MM-dd", CultureInfo.InvariantCulture), path);
            }
        }
    }

    private static string[] YearDirectories(DateOnly first, DateOnly last) =>
        [.. Enumerable.Range(first.Year, last.Year - first.Year + 1).Select(y => y.ToString("0000", CultureInfo.InvariantCulture))];

    private static string[] LatestRootPaths() => [LatestRoot, .. Signatures.Names.Select(name => Signatures.PathFor(LatestRoot, name))];

    private static string[] ReportPaths() => File.Exists(SignatureReportPath) ? [SignatureReportPath] : [];

    // Every path the builder writes, for checking that the worktree is clean before it appends.
    private static string[] DataPaths()
    {
        List<string> paths = [GenesisPath, RootsDirectory, .. LatestRootPaths(), .. ReportPaths()];
        paths.AddRange(Directory.EnumerateDirectories(".").Select(Path.GetFileName).Where(d => d is not null && IsYear(d))!);
        return [.. paths];
    }

    internal static string DayPath(DateOnly day) => $"{day.Year.ToString("0000", CultureInfo.InvariantCulture)}/{Hashing.Date(day)}.txt";

    internal static string RootPath(DateOnly day) => $"{RootsDirectory}/{day.Year.ToString("0000", CultureInfo.InvariantCulture)}/{Hashing.Date(day)}.txt";

    internal static async Task<string> Git(params string[] args)
    {
        ProcessStartInfo start = new("git") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string arg in args)
            start.ArgumentList.Add(arg);
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("Could not start git");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"git {args[0]} failed: {(await error).Trim()} {(await output).Trim()}");
        return (await output).Trim();
    }
}
