using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using NuGet.Versioning;

namespace NuGetChecksumCommons;

internal readonly record struct PackageIdentity(string Id, string Version)
{
    private static readonly Regex IdPattern = new(@"^[\w.-]+\z", RegexOptions.CultureInvariant);

    public static string NormalizeId(string id)
    {
        string normalizedId = id.ToLowerInvariant();
        if (normalizedId is "." or ".." || !IdPattern.IsMatch(normalizedId))
            throw new FormatException($"Invalid NuGet package ID: {id}");
        return normalizedId;
    }

    public static PackageIdentity Parse(string id, string version)
    {
        string normalizedId = NormalizeId(id);
        if (!NuGetVersion.TryParse(version, out NuGetVersion? parsed))
            throw new FormatException($"Invalid NuGet version: {version}");

        return new(normalizedId, parsed.ToNormalizedString().ToLowerInvariant());
    }

    public static PackageIdentity ParseNormalized(string id, string version)
    {
        PackageIdentity parsed = Parse(id, version);
        if (parsed.Id != id || parsed.Version != version)
            throw new FormatException($"Package identity is not normalized: {id} {version}");
        return parsed;
    }
}

internal sealed record Ranking(string Id, long Downloads);

internal sealed record PackageVersion(
    string Id,
    string Version,
    DateTimeOffset Created,
    long Size,
    string CatalogSha512,
    string PackageHashAlgorithm)
{
    [JsonIgnore]
    public PackageIdentity Identity => new(Id, Version);
}

internal sealed record Inventory(DateOnly Through, PackageVersion[] Versions)
{
    [JsonIgnore]
    public DateOnly First => Versions.Length == 0
        ? throw new FormatException("The selected packages have no available package versions.")
        : DateOnly.FromDateTime(Versions.Min(v => v.Created.UtcDateTime));
}

// The archive's size and digests, and the digests of the files.sum generated from it, or why one can't be made.
internal sealed record PackageDigest(long Bytes, string Sha512, string Sha3_512,
    long? FilesSumBytes = null, string? FilesSumSha512 = null, string? FilesSumSha3_512 = null, string? FilesSumError = null)
{
    [JsonIgnore]
    public bool IsComplete => HasFilesSum || FilesSumError is not null;

    [JsonIgnore]
    public string Sha512Base64 => Convert.ToBase64String(Convert.FromHexString(Sha512));

    [JsonIgnore]
    public bool HasFilesSum => FilesSumSha512 is not null && FilesSumSha3_512 is not null && FilesSumBytes > 0;
}

internal readonly record struct DualHash(string Sha512, string Sha3_512)
{
    public string Tagged => $"sha512:{Sha512} sha3-512:{Sha3_512}";
}

internal static class CommonsData
{
    public const string InventoryPath = "cache/inventory.json";
    public const string RankingPath = "cache/top-packages.tsv";
    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static Ranking[] ReadRanking()
    {
        string[] lines = File.ReadAllLines(RankingPath);
        if (lines.Length != 1_201 || lines[0] != "id\ttotal_downloads\tfetched_utc")
            throw new FormatException($"{RankingPath}: expected the pinned list of 1,200 package IDs");

        HashSet<string> ids = new(StringComparer.Ordinal);
        return lines.Skip(1).Select((line, index) =>
        {
            string[] fields = line.Split('\t');
            if (fields.Length != 3 ||
                !long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out long downloads))
                throw new FormatException($"{RankingPath}:{index + 2}: invalid package row");

            string id = PackageIdentity.NormalizeId(fields[0]);
            if (id != fields[0])
                throw new FormatException($"{RankingPath}:{index + 2}: package ID is not lowercased");
            if (!ids.Add(id))
                throw new FormatException($"{RankingPath}:{index + 2}: duplicate package ID");
            return new Ranking(id, downloads);
        }).ToArray();
    }

    public static void PinSelection()
    {
        Ranking[] ranking = ReadRanking();
        string[] source = File.ReadAllLines(RankingPath);
        string[] output = ["sha512:name\ttotal_downloads\tfetched_utc"];
        output = [.. output, .. source.Skip(1).Select(line =>
        {
            string[] fields = line.Split('\t');
            string hash = Hashing.PackageName(fields[0]);
            return $"sha512:{hash}\t{fields[1]}\t{fields[2]}";
        })];
        Directory.CreateDirectory("inputs");
        string path = "inputs/package-selection.tsv";
        byte[] bytes = Hashing.Utf8Lines(output);
        if (File.Exists(path) && !File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes))
            throw new FormatException($"{path}: refusing to change the pinned package selection");
        if (!File.Exists(path))
            File.WriteAllBytes(path, bytes);
        Console.WriteLine($"Pinned {ranking.Length:N0} package names as SHA-512 digests in {path}.");
    }

    public static Inventory ReadInventory()
    {
        Inventory inventory = ReadJson<Inventory>(InventoryPath);
        HashSet<PackageIdentity> selected = [.. Selection.Read()];
        HashSet<PackageIdentity> identities = [];
        foreach (PackageVersion version in inventory.Versions)
        {
            PackageIdentity identity = PackageIdentity.ParseNormalized(version.Id, version.Version);
            DateOnly day = DateOnly.FromDateTime(version.Created.UtcDateTime);
            if (!selected.Remove(identity) || !identities.Add(identity) || version.Size <= 0 ||
                day > inventory.Through || !string.Equals(version.PackageHashAlgorithm, "SHA512", StringComparison.OrdinalIgnoreCase) ||
                !IsBase64Sha512(version.CatalogSha512))
            {
                throw new FormatException($"{InventoryPath}: invalid or unselected inventory entry {version.Id} {version.Version}");
            }
        }

        if (selected.Count > 0)
            throw new FormatException($"{InventoryPath}: {selected.Count:N0} selected versions are missing; run `commons inventory`");
        return inventory;
    }

    public static T ReadJson<T>(string path) =>
        JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), JsonOptions) ??
        throw new FormatException($"{path}: expected a JSON value");

    public static void WriteJson<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(value, JsonOptions) + "\n", new UTF8Encoding(false));
        File.Move(temporary, path, overwrite: true);
    }

    public static bool IsHexDigest(string value) =>
        value.Length == 128 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool IsBase64Sha512(string value)
    {
        try { return Convert.FromBase64String(value).Length == 64; }
        catch (FormatException) { return false; }
    }
}
