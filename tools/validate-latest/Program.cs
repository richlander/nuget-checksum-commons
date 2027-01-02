// Restore test for the checksum commons: verify the signed root down to every
// day file, then check the latest version of each selected package against it.
// Shares no code with tools/commons.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NuGet.Versioning;

const string ServiceIndex = "https://api.nuget.org/v3/index.json";
string[] signers = ["ml-dsa-87", "slh-dsa-shake-256s", "rsa-3072"];
string reportPath = args.Length > 0 ? args[0] : "reports/validate-latest.md";
string detailsPath = "cache/validate-latest.json";
Stopwatch clock = Stopwatch.StartNew();

try
{
    return await Run();
}
catch (Exception error) when (error is FormatException or IOException or HttpRequestException or JsonException)
{
    Console.Error.WriteLine($"Validation failed: {error.Message}");
    return 1;
}

async Task<int> Run()
{
    // 1. The commons: genesis -> every day file, chained by its spine lines -> the signed root.
    const string rootPath = "root.txt";
    foreach (string signer in signers)
        VerifySignature(signer, rootPath, $"{rootPath}.sig-{signer}");
    string[] root = Lines(File.ReadAllBytes(rootPath), rootPath, "# nuget-commons-root/v1");
    if (root.Length != 3 || !root[0].StartsWith("date:", StringComparison.Ordinal))
        throw new FormatException($"{rootPath}: a root is its contract line, a date line and two spine lines");
    DateOnly rootDate = DateOnly.ParseExact(root[0][5..], "yyyy-MM-dd", CultureInfo.InvariantCulture);

    byte[] origin = Encoding.UTF8.GetBytes("log.tegun.org");
    string previous = $"spine sha3-512:{Convert.ToHexStringLower(Sha3_512Hasher.Hash(origin))}\nspine sha512:{Convert.ToHexStringLower(SHA512.HashData(origin))}\n";
    if (File.ReadAllText("genesis.txt") != "# nuget-commons-day/v1\n" + previous)
        throw new FormatException("genesis.txt: not the contract line and the hashes of the origin");

    // "sha512:<package key>" -> the day it is in and its values: size, sha3-512, sha512, then the
    // files.sum sha3-512 and sha512, or "none" for both.
    Dictionary<string, (DateOnly Day, string[] Values)> recorded = new(StringComparer.Ordinal);
    int dayCount = 0;
    string[] dayPaths = [.. Directory.GetDirectories(".").Select(Path.GetFileName).Where(d => d!.Length == 4 && d.All(char.IsAsciiDigit))
        .SelectMany(d => Directory.GetFiles(d!, "*.txt")).Order(StringComparer.Ordinal)];
    foreach (string dayPath in dayPaths)
    {
        byte[] dayBytes = File.ReadAllBytes(dayPath);
        string[] lines = Lines(dayBytes, dayPath, "# nuget-commons-day/v1");
        if (lines.Length < 2)
            throw new FormatException($"{dayPath}: no spine lines");
        // The spine: the day before's spine lines, then this file up to its own spine lines.
        string spine = $"{lines[^2]}\n{lines[^1]}\n";
        byte[] input = [.. Encoding.UTF8.GetBytes(previous), .. dayBytes[..^Encoding.UTF8.GetByteCount(spine)]];
        if (spine != $"spine sha3-512:{Convert.ToHexStringLower(Sha3_512Hasher.Hash(input))}\nspine sha512:{Convert.ToHexStringLower(SHA512.HashData(input))}\n")
            throw new FormatException($"{dayPath}: spine lines do not match");
        previous = spine;

        DateOnly day = DateOnly.ParseExact(Path.GetFileNameWithoutExtension(dayPath), "yyyy-MM-dd", CultureInfo.InvariantCulture);
        string[] package = lines[..^2];
        for (int i = 0; i < package.Length;)
        {
            string target = package[i][..package[i].IndexOf(' ')];
            string[] expected = [$"{target} size:", $"{target} sha3-512:", $"{target} sha512:", $"{target}/files.sum sha3-512:", $"{target}/files.sum sha512:"];
            bool none = i + 3 < package.Length && package[i + 3] == $"{target}/files.sum none";
            int count = none ? 4 : 5;
            if (i + count > package.Length || Enumerable.Range(0, none ? 3 : 5).Any(j => !package[i + j].StartsWith(expected[j], StringComparison.Ordinal)))
                throw new FormatException($"{dayPath}:{i + 2}: unexpected lines for {target}");
            string[] values = [.. package[i..(i + (none ? 3 : 5))].Select(l => l[(l.LastIndexOf(':') + 1)..])];
            recorded.Add(target, (day, none ? [.. values, "none", "none"] : values));
            i += count;
        }
        dayCount++;
    }
    if (previous != $"{root[1]}\n{root[2]}\n" || Path.GetFileNameWithoutExtension(dayPaths[^1]) != $"{rootDate:yyyy-MM-dd}")
        throw new FormatException($"{rootPath}: spine lines do not match the latest day");
    Console.WriteLine($"Commons valid: root {rootDate:yyyy-MM-dd}, {dayCount:N0} day files, {recorded.Count:N0} package versions, 3 root signatures.");

    // 2. The selection: plaintext IDs locally, checked against the pinned name hashes.
    string[] ids = File.ReadAllLines("cache/top-packages.tsv").Skip(1).Select(line => line.Split('\t')[0]).ToArray();
    HashSet<string> pinned = File.ReadAllLines("inputs/package-selection.tsv").Skip(1)
        .Select(line => line.Split('\t')[0]).ToHashSet(StringComparer.Ordinal);
    if (ids.Length != pinned.Count || ids.Any(id => !pinned.Contains("sha512:" + Sha512Hex(id))))
        throw new FormatException("cache/top-packages.tsv does not match inputs/package-selection.tsv");

    // 3. Each package's latest version: hash it, find its row, compare.
    using HttpClient http = new(new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        MaxConnectionsPerServer = 8
    })
    { Timeout = TimeSpan.FromMinutes(5) };
    using SemaphoreSlim throttle = new(8);
    using JsonDocument service = await GetJson(ServiceIndex);
    string Resource(string type) => service.RootElement.GetProperty("resources").EnumerateArray()
        .First(r => r.GetProperty("@type").GetString() == type).GetProperty("@id").GetString()!;
    string registrations = Resource("RegistrationsBaseUrl/3.6.0");
    string packageBase = Resource("PackageBaseAddress/3.0.0");

    int completed = 0;
    // Each pinned package's latest version and its dependency closure. Every version is
    // downloaded and checked once, however many closures it is in.
    ConcurrentDictionary<string, Task<Registered[]?>> registrationCache = new(StringComparer.Ordinal);
    ConcurrentDictionary<string, Task<Leaf?>> leafCache = new(StringComparer.Ordinal);
    ConcurrentDictionary<string, Task<Result>> checks = new(StringComparer.Ordinal);
    PackageResult[] packages = await Task.WhenAll(ids.Select(async id =>
    {
        Result tip = await Tip(id);
        if (tip.Outcome == "no-eligible-version")
            return new PackageResult(id, "", [tip], "fail");

        Dictionary<string, Result> closure = new(StringComparer.Ordinal) { [$"{tip.Id}/{tip.Version}"] = tip };
        Queue<Result> pending = new([tip]);
        while (pending.TryDequeue(out Result? from))
        {
            if (from.Dependencies is null)
                continue;
            foreach ((string dependencyId, string range) in from.Dependencies)
            {
                Result result = await Resolve(dependencyId, range, from);
                if (closure.TryAdd(result.Key, result))
                    pending.Enqueue(result);
            }
        }

        Result[] versions = [.. closure.Values.OrderBy(r => r.Id, StringComparer.Ordinal).ThenBy(r => r.Version, StringComparer.Ordinal)];
        int done = Interlocked.Increment(ref completed);
        if (done % 100 == 0)
            Console.WriteLine($"Checked {done}/{ids.Length} packages and {checks.Count:N0} distinct versions");
        return new PackageResult(id, tip.Version, versions,
            versions.All(r => r.Outcome is "pass" or "excluded" or "lower-bound-missing") ? "pass" : "fail");
    }));

    PackageResult[] ordered = [.. packages.OrderBy(p => p.Id, StringComparer.Ordinal)];
    Result[] distinct = [.. ordered.SelectMany(p => p.Versions).DistinctBy(r => r.Key).OrderBy(r => r.Key, StringComparer.Ordinal)];
    long bytes = distinct.Sum(r => r.Bytes);
    foreach (Result failure in distinct.Where(r => r.Outcome is not ("pass" or "excluded")))
        Console.WriteLine($"{failure.Outcome}: {failure.Id} {failure.Version} {failure.Detail}");
    Directory.CreateDirectory(Path.GetDirectoryName(detailsPath)!);
    File.WriteAllText(detailsPath, JsonSerializer.Serialize(ordered, new JsonSerializerOptions { WriteIndented = true }));
    WriteReport();
    // An excluded version is a correct answer: the commons records that it was withheld. A lower bound
    // that is not on nuget.org cannot be in the commons; it is reported and does not fail the package.
    int passed = ordered.Count(p => p.Outcome == "pass");
    Console.WriteLine($"Passed {passed}/{ordered.Length} packages; {distinct.Length:N0} distinct versions checked; " +
        $"report {reportPath}; details {detailsPath}");
    return passed == ordered.Length ? 0 : 2;

    // Latest = highest listed stable version, or the highest listed prerelease when there is no
    // stable one, created on or before the root date and with package bytes.
    async Task<Result> Tip(string id)
    {
        Registered[] versions = await Registration(id) ?? [];
        Registered[] listed = [.. versions.Where(v => v.Listed).OrderByDescending(v => v.Version)];
        Registered? tip = await FirstEligible(listed.Where(v => !v.Version.IsPrerelease)) ??
            await FirstEligible(listed.Where(v => v.Version.IsPrerelease));
        return tip is null
            ? new(id, "", null, 0, "no-eligible-version", $"no listed version created on or before {rootDate:yyyy-MM-dd}", null)
            : await Check(id, tip);
    }

    // The inclusive lower bound of the range, exactly: the version a dependencies.sum entry names.
    async Task<Result> Resolve(string rawId, string rawRange, Result from)
    {
        string id = rawId.ToLowerInvariant();
        string required = $"required by {from.Id} {from.Version}";
        if (rawRange.Length == 0 || !VersionRange.TryParse(rawRange, out VersionRange? range) || !range.HasLowerBound || !range.IsMinInclusive)
            return new(id, rawRange, null, 0, "no-lower-bound", $"{id} {rawRange} has no inclusive lower bound, {required}", null);
        string version = range.MinVersion!.ToNormalizedString().ToLowerInvariant();
        Registered? match = (await Registration(id) ?? [])
            .SingleOrDefault(v => v.Version.ToNormalizedString().ToLowerInvariant() == version);
        if (match is null || await FirstEligible([match]) is null)
            return new(id, version, null, 0, "lower-bound-missing", $"is not on nuget.org with package bytes, {required}", null);
        return await Check(id, match);
    }

    async Task<Registered?> FirstEligible(IEnumerable<Registered> candidates)
    {
        foreach (Registered candidate in candidates)
        {
            if (await CatalogLeaf(candidate.Leaf) is Leaf leaf && DateOnly.FromDateTime(leaf.Created.UtcDateTime) <= rootDate)
                return candidate;
        }
        return null;
    }

    Task<Registered[]?> Registration(string id) => registrationCache.GetOrAdd(id, async key =>
    {
        List<Registered> versions = [];
        using JsonDocument? index = await TryGetJson($"{registrations}{key}/index.json", allowNotFound: true);
        if (index is null)
            return null;
        foreach (JsonElement page in index.RootElement.GetProperty("items").EnumerateArray())
        {
            using JsonDocument? expanded = page.TryGetProperty("items", out _) ? null
                : await GetJson(page.GetProperty("@id").GetString()!);
            foreach (JsonElement item in (expanded?.RootElement ?? page).GetProperty("items").EnumerateArray())
            {
                JsonElement entry = item.GetProperty("catalogEntry");
                List<(string, string)> dependencies = [];
                if (entry.TryGetProperty("dependencyGroups", out JsonElement groups))
                {
                    foreach (JsonElement group in groups.EnumerateArray())
                    {
                        if (group.TryGetProperty("dependencies", out JsonElement deps))
                        {
                            foreach (JsonElement dependency in deps.EnumerateArray())
                                dependencies.Add((dependency.GetProperty("id").GetString()!,
                                    dependency.TryGetProperty("range", out JsonElement r) && r.ValueKind == JsonValueKind.String ? r.GetString()! : ""));
                        }
                    }
                }
                versions.Add(new(NuGetVersion.Parse(entry.GetProperty("version").GetString()!),
                    !entry.TryGetProperty("listed", out JsonElement l) || l.GetBoolean(),
                    entry.GetProperty("@id").GetString()!, [.. dependencies.Distinct()]));
            }
        }
        return [.. versions];
    });

    Task<Leaf?> CatalogLeaf(string url) => leafCache.GetOrAdd(url, async key =>
    {
        using JsonDocument catalog = await GetJson(key);
        JsonElement leaf = catalog.RootElement;
        if (!leaf.TryGetProperty("packageSize", out JsonElement size) || !size.TryGetInt64(out long bytes) || bytes <= 0)
            return null;
        return new Leaf(DateTimeOffset.Parse(leaf.GetProperty("created").GetString()!, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal), leaf.GetProperty("packageHash").GetString()!);
    });

    // Download the package, hash it, generate its files.sum, find its lines, compare all five values.
    Task<Result> Check(string id, Registered version) =>
        checks.GetOrAdd($"{id}/{version.Version.ToNormalizedString().ToLowerInvariant()}", async key =>
    {
        string normalized = key[(id.Length + 1)..];
        Leaf leaf = (await CatalogLeaf(version.Leaf))!;
        DateOnly day = DateOnly.FromDateTime(leaf.Created.UtcDateTime);
        (long size, string sha512, string sha3, string? filesSha512, string? filesSha3, string? listError) =
            await HashPackage($"{packageBase}{id}/{normalized}/{id}.{normalized}.nupkg", id, normalized, CancellationToken.None);
        Result Outcome(string outcome, string detail) => new(id, normalized, day, size, outcome, detail, version.Dependencies);

        if (Convert.ToBase64String(Convert.FromHexString(sha512)) != leaf.PackageHash)
            return Outcome("catalog-mismatch", "downloaded SHA-512 differs from catalog packageHash");

        string identity = $"sha512:{Sha512Hex($"{id} {normalized}")}";
        // The lines are in the publish day's file, or a later one when the builder saw the version late.
        if (!recorded.TryGetValue(identity, out var found))
            return Outcome("missing", $"no lines on or after {day:yyyy-MM-dd}");
        if (found.Day < day)
            return Outcome("wrong-day", $"lines are in {found.Day:yyyy-MM-dd}, before the publish day {day:yyyy-MM-dd}");
        string[] expected = [size.ToString(CultureInfo.InvariantCulture), sha3, sha512, filesSha3 ?? "none", filesSha512 ?? "none"];
        string[] names = ["size", "sha3-512", "sha512", "files.sum sha3-512", "files.sum sha512"];
        string[] differing = [.. names.Where((_, i) => found.Values[i] != expected[i])];
        return differing.Length == 0 ? Outcome("pass", "") : Outcome("digest-mismatch", string.Join(", ", differing) + " differ");
    });

    async Task<(long Size, string Sha512, string Sha3, string? FilesSha512, string? FilesSha3, string? ListError)> HashPackage(
        string url, string id, string version, CancellationToken token)
    {
        await throttle.WaitAsync(token);
        string temporary = Path.Combine(Path.GetTempPath(), $"validate-latest-{Guid.NewGuid():N}.nupkg");
        try
        {
            (long size, string sha512, string sha3) = await Download(url, temporary, token);
            try
            {
                byte[] list = FilesSumOf(temporary, id, version);
                return (size, sha512, sha3, Convert.ToHexStringLower(SHA512.HashData(list)), Convert.ToHexStringLower(Sha3_512Hasher.Hash(list)), null);
            }
            catch (InvalidDataException error)
            {
                return (size, sha512, sha3, null, null, error.Message);
            }
        }
        finally
        {
            File.Delete(temporary);
            throttle.Release();
        }
    }

    async Task<(long Size, string Sha512, string Sha3)> Download(string url, string path, CancellationToken token)
    {
        using HttpResponseMessage response = (await Send(url, token))!;
        await using Stream stream = await response.Content.ReadAsStreamAsync(token);
        await using FileStream output = File.Create(path);
        using IncrementalHash sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        using Sha3_512Hasher sha3 = new();
        byte[] buffer = new byte[128 * 1024];
        long size = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, token)) > 0)
        {
            sha512.AppendData(buffer, 0, read);
            sha3.Append(buffer.AsSpan(0, read));
            await output.WriteAsync(buffer.AsMemory(0, read), token);
            size += read;
        }
        return (size, Convert.ToHexStringLower(sha512.GetHashAndReset()), Convert.ToHexStringLower(sha3.Finish()));
    }

    // Requests are throttled for their whole duration, so queued requests do not time out.
    async Task<JsonDocument?> TryGetJson(string url, bool allowNotFound)
    {
        await throttle.WaitAsync();
        try
        {
            using HttpResponseMessage? response = await Send(url, CancellationToken.None, allowNotFound);
            if (response is null)
                return null;
            await using Stream stream = await response.Content.ReadAsStreamAsync();
            return await JsonDocument.ParseAsync(stream);
        }
        finally
        {
            throttle.Release();
        }
    }

    async Task<JsonDocument> GetJson(string url, CancellationToken token = default) => (await TryGetJson(url, allowNotFound: false))!;

    async Task<HttpResponseMessage?> Send(string url, CancellationToken token, bool allowNotFound = false)
    {
        for (int attempt = 0; ; attempt++)
        {
            HttpResponseMessage response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, token);
            if (response.IsSuccessStatusCode)
                return response;
            int status = (int)response.StatusCode;
            response.Dispose();
            if (allowNotFound && status == 404)
                return null;
            if (attempt >= 5 || status is not (429 or >= 500))
                throw new HttpRequestException($"{url}: HTTP {status}");
            await Task.Delay(TimeSpan.FromSeconds(Math.Pow(2, attempt)), token);
        }
    }

    void WriteReport()
    {
        HashSet<string> pinnedIds = new(ids, StringComparer.Ordinal);
        Result[] tips = [.. ordered.Select(p => p.Versions.First(r => r.Id == p.Id))];
        Result[] dependencies = [.. distinct.Where(r => !tips.Any(t => t.Key == r.Key))];
        DateOnly[] tipDays = [.. tips.Where(r => r.Day is not null).Select(r => r.Day!.Value)];
        StringBuilder report = new();
        report.AppendLine("# Latest-version validation");
        report.AppendLine();
        report.AppendLine("A restore test for the commons: package bytes downloaded from nuget.org today are");
        report.AppendLine("checked against the published record. Produced by `tools/validate-latest`.");
        report.AppendLine();
        report.AppendLine("## Commons");
        report.AppendLine();
        report.AppendLine($"- Root `{rootDate:yyyy-MM-dd}`; ML-DSA-87, SLH-DSA-SHAKE-256s, and RSA-3072 signatures verified against `keys/test/`.");
        report.AppendLine($"- {dayCount:N0} day files and {recorded.Count:N0} package versions verified along the chain from `genesis.txt` to the root (SHA-512 and SHA3-512 spine lines).");
        report.AppendLine();
        report.AppendLine("## Packages");
        report.AppendLine();
        report.AppendLine("For each pinned package, the latest version is the highest listed stable version, or the highest");
        report.AppendLine("listed prerelease when there is no stable one, created on or before the root date. Its dependency");
        report.AppendLine("closure is resolved from nuget.org: each declared dependency, in every dependency group, at the");
        report.AppendLine("inclusive lower bound of its range, repeated until nothing new is added. A package passes when its");
        report.AppendLine("latest version and every version in its closure is found in the commons.");
        report.AppendLine("A lower bound that is not on nuget.org is reported as `lower-bound-missing` and does not fail the package.");
        report.AppendLine();
        report.AppendLine("Each `.nupkg` is downloaded and hashed with SHA-512 and SHA3-512, and its `files.sum` is generated");
        report.AppendLine("from the archive by an implementation separate from the builder's. The package's lines are found by");
        report.AppendLine("package key in the day file for its catalog `created` date or a later one. The size, both package");
        report.AppendLine("digests and both `files.sum` digests must match, or `files.sum none` when no `files.sum` can be made.");
        report.AppendLine();
        report.AppendLine("| Pinned packages | Count |");
        report.AppendLine("| --- | ---: |");
        foreach (var group in ordered.GroupBy(p => p.Outcome).OrderBy(g => g.Key == "pass" ? 0 : 1).ThenBy(g => g.Key))
            report.AppendLine($"| {group.Key} | {group.Count():N0} |");
        report.AppendLine($"| **total** | **{ordered.Length:N0}** |");
        report.AppendLine();
        report.AppendLine("| Distinct versions checked | Latest versions | Dependencies of pinned IDs | Dependencies of other IDs |");
        report.AppendLine("| --- | ---: | ---: | ---: |");
        foreach (var group in distinct.GroupBy(r => r.Outcome).OrderBy(g => g.Key == "pass" ? 0 : 1).ThenBy(g => g.Key))
        {
            string[] keys = [.. group.Select(r => r.Key)];
            report.AppendLine($"| {group.Key} | {tips.Count(t => keys.Contains(t.Key)):N0} | " +
                $"{dependencies.Count(r => keys.Contains(r.Key) && pinnedIds.Contains(r.Id)):N0} | " +
                $"{dependencies.Count(r => keys.Contains(r.Key) && !pinnedIds.Contains(r.Id)):N0} |");
        }
        report.AppendLine($"| **total** | **{tips.DistinctBy(t => t.Key).Count():N0}** | " +
            $"**{dependencies.Count(r => pinnedIds.Contains(r.Id)):N0}** | **{dependencies.Count(r => !pinnedIds.Contains(r.Id)):N0}** |");
        report.AppendLine();
        report.AppendLine($"- Downloaded and hashed {bytes:N0} bytes ({distinct.Length:N0} distinct versions).");
        report.AppendLine($"- Closure sizes: median {Median(ordered.Select(p => p.Versions.Length))}, largest {ordered.Max(p => p.Versions.Length):N0} versions.");
        if (tipDays.Length > 0)
            report.AppendLine($"- Latest versions span {tipDays.Min():yyyy-MM-dd} through {tipDays.Max():yyyy-MM-dd}.");
        report.AppendLine($"- Run {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm} UTC in {clock.Elapsed.TotalMinutes:N1} minutes.");
        report.AppendLine();
        report.AppendLine("Package IDs are not listed here; per-package results are written to the ignored");
        report.AppendLine($"`{detailsPath}`.");
        Directory.CreateDirectory(Path.GetDirectoryName(reportPath)!);
        File.WriteAllText(reportPath, report.ToString());
    }

    static int Median(IEnumerable<int> values)
    {
        int[] sorted = [.. values.Order()];
        return sorted.Length == 0 ? 0 : sorted[sorted.Length / 2];
    }
}

static string Sha512Hex(string text) => Convert.ToHexStringLower(SHA512.HashData(Encoding.UTF8.GetBytes(text)));

// LF-terminated UTF-8 whose first line is exactly the contract; returns the data lines.
static string[] Lines(byte[] bytes, string path, string contract)
{
    if (bytes.Length == 0 || bytes[^1] != '\n' || bytes.Contains((byte)'\r'))
        throw new FormatException($"{path}: expected LF-terminated text");
    string[] lines = Encoding.UTF8.GetString(bytes, 0, bytes.Length - 1).Split('\n');
    if (lines[0] != contract)
        throw new FormatException($"{path}: first line must be {contract}");
    return lines[1..];
}

// The detached files.sum: size, sha3-512 and sha512 for each file entry, named as in the archive,
// sorted by UTF-8 bytes, after "# nuget-checksum/v1". A name listed more than once with identical
// bytes is listed once. An archive with one name listed with different bytes, a case-colliding
// name, or a non-ASCII name without the UTF-8 flag, has no files.sum.
static byte[] FilesSumOf(string archivePath, string id, string version)
{
    Encoding asciiOnly = Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
    List<(byte[] Name, string Lines)> entries = [];
    Dictionary<string, string> names = new(StringComparer.Ordinal);
    HashSet<string> folded = new(StringComparer.Ordinal);
    try
    {
        using ZipArchive zip = new(File.OpenRead(archivePath), ZipArchiveMode.Read, leaveOpen: false, asciiOnly);
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            string name = entry.FullName;
            if (name.EndsWith('/') || name == "files.sum")
                continue;
            if (name.Length == 0 || name.StartsWith('/') || name.Split('/').Contains("..") || name.IndexOfAny(['\r', '\n', '\0']) >= 0)
                throw new InvalidDataException($"unexpected entry name {name}");
            using Stream content = entry.Open();
            using MemoryStream copy = new();
            content.CopyTo(copy);
            byte[] data = copy.ToArray();
            string target = $"{id} {version}/{name}";
            string lines = $"{target} size:{data.Length}\n{target} sha3-512:{Convert.ToHexStringLower(Sha3_512Hasher.Hash(data))}\n{target} sha512:{Convert.ToHexStringLower(SHA512.HashData(data))}\n";
            if (names.TryGetValue(name, out string? earlier))
            {
                if (earlier != lines)
                    throw new InvalidDataException($"entry {name} is listed twice with different bytes");
                continue;
            }
            if (!folded.Add(new string([.. name.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c)])))
                throw new InvalidDataException($"entry {name} differs from another only by ASCII case");
            names.Add(name, lines);
            entries.Add((Encoding.UTF8.GetBytes(name), lines));
        }
    }
    catch (DecoderFallbackException)
    {
        throw new InvalidDataException("an entry name without the UTF-8 flag is not ASCII");
    }
    entries.Sort((a, b) => a.Name.AsSpan().SequenceCompareTo(b.Name));
    return Encoding.UTF8.GetBytes("# nuget-checksum/v1\n" + string.Concat(entries.Select(e => e.Lines)));
}

static void VerifySignature(string signer, string file, string signature)
{
    string key = Path.Combine("keys", "test", signer + ".pem");
    string[] arguments = signer == "rsa-3072"
        ? ["dgst", "-sha384", "-verify", key, "-signature", signature, file]
        : ["pkeyutl", "-verify", "-pubin", "-inkey", key, "-sigfile", signature, "-in", file];
    ProcessStartInfo start = new("openssl") { RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (string argument in arguments)
        start.ArgumentList.Add(argument);
    using Process process = Process.Start(start)!;
    process.WaitForExit();
    if (process.ExitCode != 0)
        throw new FormatException($"{signature}: {signer} signature does not verify");
}

internal sealed record Result(string Id, string Version, DateOnly? Day, long Bytes, string Outcome, string Detail,
    [property: System.Text.Json.Serialization.JsonIgnore] (string Id, string Range)[]? Dependencies)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string Key => $"{Id}/{Version}";
}

internal sealed record PackageResult(string Id, string Tip, Result[] Versions, string Outcome);

internal sealed record Registered(NuGetVersion Version, bool Listed, string Leaf, (string Id, string Range)[] Dependencies);

internal sealed record Leaf(DateTimeOffset Created, string PackageHash);

// SHA3-512 from the platform when available; BouncyCastle's managed implementation otherwise (macOS).
internal sealed class Sha3_512Hasher : IDisposable
{
    private readonly IncrementalHash? platform = SHA3_512.IsSupported ? IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512) : null;
    private readonly Org.BouncyCastle.Crypto.Digests.Sha3Digest fallback = new(512);

    public void Append(ReadOnlySpan<byte> data)
    {
        if (platform is not null)
            platform.AppendData(data);
        else
            fallback.BlockUpdate(data);
    }

    public byte[] Finish()
    {
        if (platform is not null)
            return platform.GetHashAndReset();
        byte[] hash = new byte[64];
        fallback.DoFinal(hash);
        return hash;
    }

    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        using Sha3_512Hasher hasher = new();
        hasher.Append(data);
        return hasher.Finish();
    }

    public void Dispose() => platform?.Dispose();
}
