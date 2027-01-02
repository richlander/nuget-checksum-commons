using System.Globalization;
using NuGetChecksumCommons;

CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;

try
{
    switch (args)
    {
        case ["init-test-keys"]:
            await Signatures.CreateTestKeys();
            return 0;
        case ["pin-selection"]:
            CommonsData.PinSelection();
            return 0;
        case ["select"]:
            await Selection.Select(DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1));
            return 0;
        case ["daily"]:
            return await Daily.Run();
        case ["inventory"]:
            return await Inventory();
        case ["fetch", ..]:
            await Fetch.Download(CommonsData.ReadInventory(), SearchDirectories(args[1..]));
            return 0;
        case ["files-sum", string archive, string id, string version]:
            using (Stream output = Console.OpenStandardOutput())
                output.Write(FilesSum.Generate(archive, PackageIdentity.Parse(id, version)));
            return 0;
        case ["measure", ..]:
            return await Measure.Run(SearchDirectories(args[1..]));
        case ["compare-sum", string sumFile]:
            return CompareSum.Run(sumFile);
        case ["build"]:
            await Manifest.Build(CommonsData.ReadInventory(), commit: false);
            return 0;
        case ["publish"]:
            await Manifest.Build(CommonsData.ReadInventory(), commit: true);
            return 0;
        case ["verify"]:
        case ["verify", "--keys", _]:
            if (args.Length == 3)
                Signatures.PublicDirectory = args[2];
            ManifestCheck result = await Manifest.Verify();
            Console.WriteLine($"Verified the chain from genesis through {result.Days:N0} days, {Hashing.Date(result.First)} through " +
                $"{Hashing.Date(result.Last)}: {result.Versions:N0} package versions ({result.NoFilesSum:N0} with files.sum none); " +
                $"{result.Roots:N0} roots from {Hashing.Date(result.FirstRoot)}; signatures checked with {Signatures.PublicDirectory}");
            return 0;
        case ["find", string id, string version]:
            return Find(id, version);
        case ["verify-history"]:
            Console.WriteLine($"Verified {await History.Verify():N0} data commits (the first root, then one per day)");
            return 0;
        default:
            Console.Error.WriteLine("Usage: commons init-test-keys | pin-selection | select | daily | inventory | fetch [--search DIR]... | build | publish | verify [--keys DIR] | find <id> <version> | verify-history | files-sum <nupkg> <id> <version> | compare-sum <packages.sum> | measure [--search DIR]...");
            return 2;
    }
}
catch (Exception error) when (error is IOException or FormatException or HttpRequestException or
    System.Text.Json.JsonException or InvalidOperationException or KeyNotFoundException or
    System.ComponentModel.Win32Exception or OperationCanceledException or UnauthorizedAccessException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static async Task<int> Inventory()
{
    if (!File.Exists(CommonsData.RankingPath))
    {
        Console.Error.WriteLine($"Copy the pinned package selection to {CommonsData.RankingPath}; plaintext package IDs are intentionally not tracked.");
        return 1;
    }

    // Refreshes through the last complete UTC day, reusing catalog facts already inventoried.
    DateOnly through = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1);
    Dictionary<PackageIdentity, PackageVersion> known = File.Exists(CommonsData.InventoryPath)
        ? CommonsData.ReadJson<Inventory>(CommonsData.InventoryPath).Versions.ToDictionary(v => v.Identity)
        : [];
    using (NuGetSource source = await NuGetSource.Connect())
    {
        Inventory inventory = await source.Inventory(Selection.Read(), through, known);
        CommonsData.WriteJson(CommonsData.InventoryPath, inventory);
    }

    Inventory result = CommonsData.ReadInventory();
    long bytes = result.Versions.Sum(version => version.Size);
    Console.WriteLine($"{result.Versions.Length:N0} versions, {bytes:N0} catalog bytes, " +
        $"{Hashing.Date(result.First)} through {Hashing.Date(result.Through)} UTC");
    return 0;
}

static string[] SearchDirectories(string[] options)
{
    List<string> directories = [];
    for (int i = 0; i < options.Length; i += 2)
    {
        if (options[i] != "--search" || i + 1 >= options.Length)
            throw new FormatException("Usage: commons fetch|measure [--search DIR]...");
        directories.Add(options[i + 1]);
    }
    return [.. directories];
}

static int Find(string id, string version)
{
    foreach ((DateOnly day, DayEntry entry) in Manifest.Find(id, version))
        Console.WriteLine($"{Hashing.Date(day)}\tsha512:{entry.Key}\tsize:{entry.Size} sha512:{entry.Sha512} " +
            $"files.sum {(entry.HasFilesSum ? "sha512:" + entry.FilesSumSha512 : "none")}");
    return 0;
}
