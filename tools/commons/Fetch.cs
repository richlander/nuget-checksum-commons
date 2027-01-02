using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NuGetChecksumCommons;

internal static class Fetch
{
    public const string FailureLogPath = "cache/validation-failures.jsonl";
    public const string ArchiveDirectory = "cache/archives";
    public const string SummaryPath = "cache/fetch-summary.json";

    // Gets each selected version's archive, from a local copy whose bytes match the catalog or
    // by download, then records its size, both digests, and the digests of its files.sum, or that it has
    // none. A failed download is logged and tried again on the next run. A signature failure is logged
    // and the package keeps its digests: the commons records bytes, whatever the verifier says.
    public static async Task Download(Inventory inventory, IReadOnlyList<string> searchDirectories)
    {
        HashSet<PackageIdentity> failed = ReadFailures();
        PackageVersion[] needed = inventory.Versions
            .Where(version => !HasDigest(version.Identity))
            .ToArray();
        FetchSummary summary = File.Exists(SummaryPath) ? CommonsData.ReadJson<FetchSummary>(SummaryPath) : new(0, 0, 0, 0);
        if (needed.Length == 0)
        {
            Report(inventory, failed);
            return;
        }

        Dictionary<long, List<string>> local = IndexLocalArchives(searchDirectories,
            [.. needed.Select(v => v.Size)]);
        Console.WriteLine($"Indexed {local.Values.Sum(l => l.Count):N0} local archives with a size that a needed version has");

        string sdk = await SdkVersion();
        using NuGetSource source = await NuGetSource.Connect();
        int reused = 0, downloaded = 0, verifiedBefore = 0, completed = 0;
        long downloadedBytes = 0;
        for (int offset = 0; offset < needed.Length; offset += 16)
        {
            PackageVersion[] batch = needed.Skip(offset).Take(16).ToArray();
            ConcurrentBag<Prepared> ready = [];
            ConcurrentBag<ValidationFailure> failures = [];
            await Parallel.ForEachAsync(batch, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (version, token) =>
            {
                PackageDigest? earlier = ReadEarlierDigest(version.Identity);
                string? found = FindLocal(version, local);
                bool fromLocal = found is not null;
                string path = ArchivePath(version.Identity);
                PackageDigest digest;
                if (found is not null)
                {
                    if (found != path)
                        CopyArchive(found, path);
                    digest = DigestFile(path);
                }
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    string temporary = path + ".tmp";
                    File.Delete(temporary);
                    try
                    {
                        digest = await source.DownloadAndDigest(version, temporary, token);
                    }
                    catch (FormatException error)
                    {
                        File.Delete(temporary);
                        failures.Add(Failure(version, sdk, "download", error.Message));
                        return;
                    }
                    File.Move(temporary, path, overwrite: true);
                }

                if (digest.Bytes != version.Size || digest.Sha512Base64 != version.CatalogSha512)
                {
                    failures.Add(Failure(version, sdk, "download", "archive size or SHA-512 differs from the catalog"));
                    return;
                }
                if (earlier is not null && (earlier.Sha512 != digest.Sha512 || earlier.Sha3_512 != digest.Sha3_512 || earlier.Bytes != digest.Bytes))
                    throw new InvalidOperationException($"{version.Id} {version.Version}: archive digests differ from the earlier build");

                PackageDigest complete;
                try
                {
                    byte[] filesSum = FilesSum.Generate(path, version.Identity);
                    DualHash list = Hashing.Compute(filesSum);
                    complete = digest with { FilesSumBytes = filesSum.Length, FilesSumSha512 = list.Sha512, FilesSumSha3_512 = list.Sha3_512 };
                }
                catch (Exception error) when (error is FormatException or InvalidDataException)
                {
                    Console.WriteLine($"No files.sum for {version.Id} {version.Version}: {error.Message}");
                    complete = digest with { FilesSumError = error.Message };
                }
                ready.Add(new(version, path, complete, fromLocal, NeedsSignatureCheck: earlier is null));
            });

            // An earlier build already ran NuGet's verifier on these exact bytes. A failure is logged for the
            // report; the package keeps its lines.
            List<Prepared> accepted = [.. ready];
            Prepared[] check = [.. ready.Where(item => item.NeedsSignatureCheck)];
            if (check.Length > 0 && await VerifySignatures(check.Select(item => item.Path)) is not null)
            {
                foreach (Prepared item in check)
                {
                    if (await VerifySignatures([item.Path]) is string output)
                        failures.Add(Failure(item.Version, sdk, "signature", output));
                }
            }

            foreach (ValidationFailure failure in failures.OrderBy(f => f.Id, StringComparer.Ordinal)
                .ThenBy(f => f.Version, StringComparer.Ordinal))
            {
                AppendFailure(failure);
                failed.Add(PackageIdentity.Parse(failure.Id, failure.Version));
                Console.WriteLine($"FAILED {failure.Id} {failure.Version} ({failure.Stage}: {string.Join(", ", failure.Codes)})" +
                    (failure.Stage == "download" ? "; tried again on the next run" : "; recorded, and listed in the signature report"));
            }

            foreach (Prepared item in accepted)
            {
                CommonsData.WriteJson(CachePath(item.Version.Identity), item.Digest);
                if (item.FromLocal)
                    reused++;
                else
                {
                    downloaded++;
                    downloadedBytes += item.Digest.Bytes;
                }
                if (!item.NeedsSignatureCheck)
                    verifiedBefore++;
            }

            int before = completed;
            completed += batch.Length;
            if (completed / 256 != before / 256 || completed == needed.Length)
                Console.WriteLine($"Processed {completed:N0}/{needed.Length:N0} versions: {reused:N0} from local archives, " +
                    $"{downloaded:N0} downloaded ({downloadedBytes:N0} bytes), {failed.Count:N0} failures logged");
        }

        CommonsData.WriteJson(SummaryPath, new FetchSummary(summary.FromLocal + reused, summary.Downloaded + downloaded,
            summary.DownloadedBytes + downloadedBytes, summary.SignatureCheckedBefore + verifiedBefore));
        Report(inventory, failed);
    }

    // Copies each accepted version's archive into cache/archives from a local copy whose bytes match the catalog.
    public static void CollectArchives(Inventory inventory, IReadOnlyList<string> searchDirectories)
    {
        PackageVersion[] missing = [.. inventory.Versions.Where(v => HasDigest(v.Identity) && !File.Exists(ArchivePath(v.Identity)))];
        if (missing.Length == 0)
            return;
        Dictionary<long, List<string>> local = IndexLocalArchives(searchDirectories, [.. missing.Select(v => v.Size)]);
        foreach (PackageVersion version in missing)
        {
            string found = FindLocal(version, local) ??
                throw new FileNotFoundException($"{version.Id} {version.Version}: no local archive matches the catalog; run `commons fetch`");
            CopyArchive(found, ArchivePath(version.Identity));
        }
        Console.WriteLine($"Copied {missing.Length:N0} archives into {ArchiveDirectory}");
    }

    private static void CopyArchive(string source, string destination)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.Copy(source, destination + ".tmp", overwrite: true);
        File.Move(destination + ".tmp", destination, overwrite: true);
    }

    public static string ArchivePath(PackageIdentity identity) =>
        Path.Combine(ArchiveDirectory, identity.Id, identity.Version + ".nupkg");

    public static bool HasDigest(PackageIdentity identity) =>
        File.Exists(CachePath(identity)) && CommonsData.ReadJson<PackageDigest>(CachePath(identity)).IsComplete;

    private static PackageDigest? ReadEarlierDigest(PackageIdentity identity) =>
        File.Exists(CachePath(identity)) ? CommonsData.ReadJson<PackageDigest>(CachePath(identity)) : null;

    // Local archives are only candidates: one is used when its bytes match the catalog SHA-512.
    private static Dictionary<long, List<string>> IndexLocalArchives(IReadOnlyList<string> directories, HashSet<long> sizes)
    {
        Dictionary<long, List<string>> index = [];
        EnumerationOptions options = new() { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string directory in directories.Prepend(ArchiveDirectory).Where(Directory.Exists).Distinct())
        {
            foreach (string path in Directory.EnumerateFiles(directory, "*.nupkg", options))
            {
                long length = new FileInfo(path).Length;
                if (sizes.Contains(length))
                {
                    if (!index.TryGetValue(length, out List<string>? paths))
                        index.Add(length, paths = []);
                    paths.Add(path);
                }
            }
        }
        return index;
    }

    private static string? FindLocal(PackageVersion version, Dictionary<long, List<string>> local)
    {
        if (!local.TryGetValue(version.Size, out List<string>? candidates))
            return null;
        string preferred = ArchivePath(version.Identity);
        foreach (string path in candidates.OrderBy(p => p == preferred ? 0 : 1))
        {
            using FileStream stream = File.OpenRead(path);
            if (Convert.ToBase64String(SHA512.HashData(stream)) == version.CatalogSha512)
                return path;
        }
        return null;
    }

    private static PackageDigest DigestFile(string path)
    {
        using FileStream stream = File.OpenRead(path);
        using IncrementalHash sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        using Sha3_512Hasher sha3 = new();
        byte[] buffer = new byte[128 * 1024];
        long total = 0;
        int read;
        while ((read = stream.Read(buffer)) > 0)
        {
            sha512.AppendData(buffer, 0, read);
            sha3.Append(buffer.AsSpan(0, read));
            total += read;
        }
        return new(total, Convert.ToHexStringLower(sha512.GetHashAndReset()), Convert.ToHexStringLower(sha3.Finish()));
    }

    public static HashSet<PackageIdentity> ReadFailures() => [.. ReadFailureRecords().Keys];

    public static Dictionary<PackageIdentity, ValidationFailure> ReadFailureRecords()
    {
        Dictionary<PackageIdentity, ValidationFailure> failed = [];
        if (!File.Exists(FailureLogPath))
            return failed;
        foreach (string line in File.ReadLines(FailureLogPath).Where(line => line.Length > 0))
        {
            ValidationFailure failure = JsonSerializer.Deserialize<ValidationFailure>(line, CommonsData.JsonOptions) ??
                throw new FormatException($"{FailureLogPath}: invalid entry");
            failed[PackageIdentity.Parse(failure.Id, failure.Version)] = failure;
        }
        return failed;
    }

    private static void Report(Inventory inventory, HashSet<PackageIdentity> failed)
    {
        int mismatches = 0;
        foreach (PackageVersion version in inventory.Versions.Where(v => HasDigest(v.Identity)))
        {
            if (ReadDigest(version.Identity).Sha512Base64 != version.CatalogSha512)
            {
                Console.WriteLine($"MISMATCH {version.Identity.Id} {version.Identity.Version}: cached SHA-512 does not match the catalog");
                mismatches++;
            }
        }

        if (mismatches != 0)
            throw new InvalidOperationException($"Found {mismatches} cached digests that differ from catalog packageHash.");
        int missing = inventory.Versions.Count(v => !HasDigest(v.Identity));
        int noFilesSum = inventory.Versions.Count(v => HasDigest(v.Identity) && !ReadDigest(v.Identity).HasFilesSum);
        int signature = inventory.Versions.Count(v => failed.Contains(v.Identity) && HasDigest(v.Identity));
        Console.WriteLine($"Digests for {inventory.Versions.Length - missing:N0}/{inventory.Versions.Length:N0} versions; " +
            $"{noFilesSum:N0} have no files.sum, {signature:N0} have a failure logged in {FailureLogPath}, {missing:N0} have no digest yet.");
    }

    private static ValidationFailure Failure(PackageVersion version, string sdk, string stage, string output) =>
        new(version.Identity.Id, version.Identity.Version, version.Created, DateTimeOffset.UtcNow, sdk, stage,
            [.. Regex.Matches(output, @"\bNU\d{4}\b").Select(m => m.Value).Distinct().Order(StringComparer.Ordinal)],
            output.Trim());

    private static void AppendFailure(ValidationFailure failure)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FailureLogPath)!);
        JsonSerializerOptions compact = new(CommonsData.JsonOptions) { WriteIndented = false };
        File.AppendAllText(FailureLogPath, JsonSerializer.Serialize(failure, compact) + "\n", new UTF8Encoding(false));
    }

    private static async Task<string> SdkVersion()
    {
        ProcessStartInfo start = new("dotnet", "--version") { RedirectStandardOutput = true, UseShellExecute = false };
        using Process process = Process.Start(start) ??
            throw new InvalidOperationException("Could not start `dotnet --version`.");
        string version = (await process.StandardOutput.ReadToEndAsync()).Trim();
        await process.WaitForExitAsync();
        return version;
    }

    public static PackageDigest ReadDigest(PackageIdentity identity)
    {
        string path = CachePath(identity);
        PackageDigest digest = CommonsData.ReadJson<PackageDigest>(path);
        if (digest.Bytes <= 0 || !CommonsData.IsHexDigest(digest.Sha512) || !CommonsData.IsHexDigest(digest.Sha3_512) ||
            !digest.IsComplete || (digest.HasFilesSum &&
                (!CommonsData.IsHexDigest(digest.FilesSumSha512!) || !CommonsData.IsHexDigest(digest.FilesSumSha3_512!))))
            throw new FormatException($"{path}: invalid cached digest, or no files.sum result; run `commons fetch`");
        return digest;
    }

    // Returns null when every package verifies; otherwise NuGet's detailed output.
    private static async Task<string?> VerifySignatures(IEnumerable<string> packages)
    {
        ProcessStartInfo start = new("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (string argument in new[] { "nuget", "verify", "--all", "--force-english-output", "--verbosity", "detailed" }
            .Concat(packages))
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start) ??
            throw new InvalidOperationException("Could not start `dotnet nuget verify`.");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return process.ExitCode == 0 ? null : $"{(await output).Trim()}\n{(await error).Trim()}".Trim();
    }

    private static string CachePath(PackageIdentity identity) =>
        Path.Combine("cache", "digests", identity.Id, identity.Version + ".json");

    private sealed record Prepared(PackageVersion Version, string Path, PackageDigest Digest, bool FromLocal, bool NeedsSignatureCheck);

    internal sealed record FetchSummary(int FromLocal, int Downloaded, long DownloadedBytes, int SignatureCheckedBefore);

    internal sealed record ValidationFailure(
        string Id,
        string Version,
        DateTimeOffset Created,
        DateTimeOffset CheckedUtc,
        string Sdk,
        string Stage,
        string[] Codes,
        string Output);
}
