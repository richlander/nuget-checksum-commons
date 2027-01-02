using System.Text;

namespace NuGetChecksumCommons;

// Measurements of the files.sum that the build generates for each published package.
internal static class Measure
{
    public const string ReportPath = "cache/files-sum-measurements.json";

    // Open Packaging Conventions files that NuGet's packer adds; the signature file is counted on its own.
    private static bool IsPackagingFile(string path) =>
        path == "[Content_Types].xml" || path == "_rels/.rels" ||
        (path.StartsWith("package/services/metadata/core-properties/", StringComparison.Ordinal) &&
         path.EndsWith(".psmdcp", StringComparison.Ordinal));

    public static async Task<int> Run(IReadOnlyList<string> searchDirectories)
    {
        Inventory inventory = CommonsData.ReadInventory();
        HashSet<PackageIdentity> failed = Fetch.ReadFailures();
        Fetch.CollectArchives(inventory, searchDirectories);

        List<long> sizes = [];
        List<int> fileCounts = [];
        int mixedCaseNuspec = 0, percentPackages = 0, percentFiles = 0, packagingFiles = 0, signatureFiles = 0, mismatches = 0;
        long totalFiles = 0;
        foreach (PackageVersion version in inventory.Versions.Where(v => !failed.Contains(v.Identity)))
        {
            string archive = Fetch.ArchivePath(version.Identity);
            byte[] list = FilesSum.Generate(archive, version.Identity);
            DualHash hash = Hashing.Compute(list);
            PackageDigest digest = Fetch.ReadDigest(version.Identity);
            if (hash.Sha512 != digest.FilesSumSha512 || hash.Sha3_512 != digest.FilesSumSha3_512 || list.Length != digest.FilesSumBytes)
            {
                Console.WriteLine($"MISMATCH {version.Id} {version.Version}: regenerated files.sum differs from the cached digest");
                mismatches++;
            }

            string prefix = $"{version.Id} {version.Version}/";
            // Each file has a size line first; the path runs from the prefix to the last space.
            string[] paths = [.. Encoding.UTF8.GetString(list).Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1)
                .Where(line => line.AsSpan(line.LastIndexOf(' ') + 1).StartsWith("size:", StringComparison.Ordinal))
                .Select(line => line[prefix.Length..line.LastIndexOf(' ')])];
            sizes.Add(list.Length);
            fileCounts.Add(paths.Length);
            totalFiles += paths.Length;
            if (paths.Any(p => !p.Contains('/') && p.EndsWith(".nuspec", StringComparison.OrdinalIgnoreCase) && p != p.ToLowerInvariant()))
                mixedCaseNuspec++;
            int percent = paths.Count(p => p.Contains('%'));
            percentFiles += percent;
            if (percent > 0)
                percentPackages++;
            packagingFiles += paths.Count(IsPackagingFile);
            signatureFiles += paths.Count(p => p == ".signature.p7s");
        }

        sizes.Sort();
        fileCounts.Sort();
        var result = new
        {
            Packages = sizes.Count,
            Excluded = inventory.Versions.Count(v => failed.Contains(v.Identity)),
            FilesSumBytes = new { Smallest = sizes[0], Median = Median(sizes), Largest = sizes[^1], Total = sizes.Sum() },
            FilesPerPackage = new { Median = Median([.. fileCounts.Select(c => (long)c)]), Largest = fileCounts[^1], Total = totalFiles },
            NuspecNameNotLowerCase = mixedCaseNuspec,
            PackagesWithPercentEscapedNames = percentPackages,
            PercentEscapedFiles = percentFiles,
            PackagingFiles = packagingFiles,
            SignatureFiles = signatureFiles,
            Mismatches = mismatches
        };
        CommonsData.WriteJson(ReportPath, result);
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result, CommonsData.JsonOptions));
        await Task.CompletedTask;
        return mismatches == 0 ? 0 : 2;
    }

    private static double Median(List<long> sorted) =>
        sorted.Count % 2 == 1 ? sorted[sorted.Count / 2] : (sorted[sorted.Count / 2 - 1] + sorted[sorted.Count / 2]) / 2.0;
}
