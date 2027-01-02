namespace NuGetChecksumCommons;

// The daily run: refresh the package set (tips and their lower-bound closure), find versions the commons has
// not recorded, fetch and validate them, and append one signed day per commit through the
// last complete UTC day. It needs only the commons, the plaintext pinned IDs, and the keys.
internal static class Daily
{
    public static async Task<int> Run()
    {
        if (!File.Exists(CommonsData.RankingPath))
        {
            Console.Error.WriteLine($"Copy the pinned package selection to {CommonsData.RankingPath}; plaintext package IDs are intentionally not tracked.");
            return 1;
        }
        if (await Manifest.Git("rev-parse", "--show-object-format") != "sha256")
            throw new InvalidOperationException("The publishing repository must use Git's SHA-256 object format.");

        DateOnly through = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1);
        DateOnly published = Manifest.LatestRootDate();
        if (published >= through)
        {
            Console.WriteLine($"Published through {Hashing.Date(published)}; nothing to do.");
            return 0;
        }

        if ((await Manifest.Git("status", "--porcelain=v1", "--", Selection.InputPath)).Length > 0)
            throw new InvalidOperationException($"Refusing to run: {Selection.InputPath} has uncommitted changes.");
        PackageIdentity[] selected = await Selection.Select(through);
        if ((await Manifest.Git("status", "--porcelain=v1", "--", Selection.InputPath)).Length > 0)
        {
            await Manifest.Git("add", "--", Selection.InputPath);
            await Manifest.Git("commit", "-m", $"Update the package set through {Hashing.Date(through)}");
        }

        Manifest.Recorded recorded = Manifest.ReadRecorded();
        HashSet<PackageIdentity> skip = [.. selected.Where(v => recorded.Keys.Contains(Format.PackageKey(v)))];
        Inventory inventory;
        using (NuGetSource source = await NuGetSource.Connect())
            inventory = await source.Inventory(selected, through, new Dictionary<PackageIdentity, PackageVersion>(), skip);
        Console.WriteLine($"{inventory.Versions.Length:N0} selected versions not yet recorded, created through {Hashing.Date(through)}");

        await Fetch.Download(inventory, []);
        await Manifest.Build(inventory, commit: true);
        return 0;
    }
}
