using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace NuGetChecksumCommons;

internal sealed class NuGetSource : IDisposable
{
    private const string ServiceIndexUrl = "https://api.nuget.org/v3/index.json";
    private const int Concurrency = 8;
    private readonly HttpClient client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        MaxConnectionsPerServer = Concurrency
    })
    {
        Timeout = TimeSpan.FromMinutes(3)
    };

    private Uri registrations = null!;
    private Uri catalog = null!;
    private Uri packageBase = null!;

    public static async Task<NuGetSource> Connect()
    {
        NuGetSource source = new();
        try
        {
            using JsonDocument index = await source.GetJson(new Uri(ServiceIndexUrl));
            JsonElement resources = index.RootElement.GetProperty("resources");
            Uri Resource(string name) => new(resources.EnumerateArray()
                .First(r => Text(r, "@type") == name).GetProperty("@id").GetString()!);
            source.registrations = Resource("RegistrationsBaseUrl/3.6.0");
            source.catalog = new Uri(Resource("Catalog/3.0.0"), ".");
            source.packageBase = Resource("PackageBaseAddress/3.0.0");
            return source;
        }
        catch
        {
            source.Dispose();
            throw;
        }
    }

    // Catalog facts for each selected version, created on or before `through`. Versions already
    // in `known` reuse their catalog facts; versions whose name hash and version are in `skip`
    // (already recorded in the commons) are left out.
    public async Task<Inventory> Inventory(PackageIdentity[] selected, DateOnly through,
        IReadOnlyDictionary<PackageIdentity, PackageVersion> known, IReadOnlySet<PackageIdentity>? skip = null)
    {
        ConcurrentBag<PackageVersion> versions = [];
        PackageIdentity[] wanted = [.. selected.Where(identity => skip?.Contains(identity) != true)];
        await Parallel.ForEachAsync(wanted.GroupBy(e => e.Id), new ParallelOptions { MaxDegreeOfParallelism = Concurrency },
            async (group, cancellationToken) =>
            {
                RegistrationEntry[]? entries = group.All(known.ContainsKey) ? null
                    : await Registration(group.Key, cancellationToken) ??
                        throw new FormatException($"Selected package {group.Key} has no registration");
                foreach (PackageIdentity identity in group)
                {
                    PackageVersion version = known.TryGetValue(identity, out PackageVersion? cached) ? cached
                        : await Version(entries!.SingleOrDefault(e => e.Identity == identity) ??
                            throw new FormatException($"Selected version {identity.Id} {identity.Version} is not in its registration"),
                            known, cancellationToken) ??
                        throw new FormatException($"Selected version {identity.Id} {identity.Version} has no package bytes");
                    if (DateOnly.FromDateTime(version.Created.UtcDateTime) > through)
                        throw new FormatException($"Selected version {identity.Id} {identity.Version} was created after {Hashing.Date(through)}");
                    versions.Add(version);
                }
            });
        Console.WriteLine($"Inventoried {versions.Count:N0} selected versions");

        PackageVersion[] result = versions.OrderBy(v => v.Created)
            .ThenBy(v => v.Id, StringComparer.Ordinal).ThenBy(v => v.Version, StringComparer.Ordinal).ToArray();
        if (result.Select(v => v.Identity).Distinct().Count() != result.Length)
            throw new FormatException("NuGet returned duplicate normalized package identities.");
        return new Inventory(through, result);
    }

    public Task<PackageDigest> DownloadAndDigest(PackageVersion version, string temporaryPath, CancellationToken token)
    {
        Uri url = new(packageBase, $"{version.Id}/{version.Version}/{version.Id}.{version.Version}.nupkg");
        return Retry(url, async (response, cancellationToken) =>
        {
            await using Stream input = await response.Content.ReadAsStreamAsync(cancellationToken);
            await using FileStream output = new(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using IncrementalHash sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            using Sha3_512Hasher sha3 = new();
            byte[] buffer = new byte[128 * 1024];
            long total = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, cancellationToken)) > 0)
            {
                sha512.AppendData(buffer, 0, read);
                sha3.Append(buffer.AsSpan(0, read));
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                total += read;
            }

            if (total != version.Size)
                throw new FormatException($"{version.Id} {version.Version}: downloaded {total} bytes, catalog says {version.Size}");

            PackageDigest digest = new(total,
                Convert.ToHexStringLower(sha512.GetHashAndReset()),
                Convert.ToHexStringLower(sha3.Finish()));
            if (digest.Sha512Base64 != version.CatalogSha512)
                throw new FormatException($"{version.Id} {version.Version}: downloaded SHA-512 does not match the catalog");
            return digest;
        }, token);
    }

    private async Task<PackageVersion?> Version(RegistrationEntry entry,
        IReadOnlyDictionary<PackageIdentity, PackageVersion> known, CancellationToken token)
    {
        if (known.TryGetValue(entry.Identity, out PackageVersion? version))
            return version;

        using JsonDocument leafDocument = await GetJson(entry.CatalogLeaf, token);
        JsonElement leaf = leafDocument.RootElement;
        if (PackageIdentity.Parse(Text(leaf, "id"), Text(leaf, "version")) != entry.Identity)
            throw new FormatException($"{entry.CatalogLeaf}: catalog identity differs from registration");
        if (!leaf.TryGetProperty("packageSize", out JsonElement sizeElement) ||
            !sizeElement.TryGetInt64(out long size) || size <= 0)
            return null;

        string algorithm = Text(leaf, "packageHashAlgorithm");
        if (!string.Equals(algorithm, "SHA512", StringComparison.OrdinalIgnoreCase))
            throw new FormatException($"{entry.CatalogLeaf}: unsupported reference hash {algorithm}");
        return new(entry.Identity.Id, entry.Identity.Version, Timestamp(leaf, "created").ToUniversalTime(), size,
            Text(leaf, "packageHash"), algorithm);
    }

    private async IAsyncEnumerable<RegistrationEntry> ReadRegistration(
        string id, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken token)
    {
        using JsonDocument root = await GetJson(new Uri(registrations, $"{id}/index.json"), token);
        foreach (JsonElement page in root.RootElement.GetProperty("items").EnumerateArray())
        {
            using JsonDocument? expanded = page.TryGetProperty("items", out JsonElement items)
                ? null
                : await GetJson(Link(registrations, page), token);
            if (expanded is not null)
                items = expanded.RootElement.GetProperty("items");

            foreach (JsonElement item in items.EnumerateArray())
            {
                JsonElement entry = item.GetProperty("catalogEntry");
                PackageIdentity identity = PackageIdentity.Parse(Text(entry, "id"), Text(entry, "version"));
                if (identity.Id != id)
                    throw new FormatException($"Registration for {id} returned {identity.Id}");
                bool listed = !entry.TryGetProperty("listed", out JsonElement listedElement) ||
                    listedElement.ValueKind != JsonValueKind.False;
                List<(string Id, string Range)> dependencies = [];
                if (entry.TryGetProperty("dependencyGroups", out JsonElement groups))
                {
                    foreach (JsonElement group in groups.EnumerateArray())
                    {
                        if (!group.TryGetProperty("dependencies", out JsonElement deps))
                            continue;
                        foreach (JsonElement dependency in deps.EnumerateArray())
                        {
                            string range = dependency.TryGetProperty("range", out JsonElement r) && r.ValueKind == JsonValueKind.String
                                ? r.GetString()! : "";
                            dependencies.Add((Text(dependency, "id"), range));
                        }
                    }
                }
                yield return new(identity, Link(catalog, entry), listed, [.. dependencies.Distinct()]);
            }
        }
    }

    private async Task<JsonDocument> GetJson(Uri url, CancellationToken token = default) =>
        await Retry(url, async (response, cancellationToken) =>
        {
            await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        }, token);

    private async Task<T> Retry<T>(Uri url, Func<HttpResponseMessage, CancellationToken, Task<T>> read,
        CancellationToken token)
    {
        for (int attempt = 0; ; attempt++)
        {
            using HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, token);
            if (response.IsSuccessStatusCode)
                return await read(response, token);
            if (attempt >= 5 || (int)response.StatusCode is not (429 or >= 500 and <= 599))
                throw new HttpRequestException($"{url}: HTTP {(int)response.StatusCode}", null, response.StatusCode);

            TimeSpan delay = response.Headers.RetryAfter?.Delta ??
                (response.Headers.RetryAfter?.Date is DateTimeOffset until
                    ? until - DateTimeOffset.UtcNow
                    : TimeSpan.FromSeconds(Math.Pow(2, attempt)));
            if (delay > TimeSpan.Zero)
                await Task.Delay(delay, token);
        }
    }

    private static Uri Link(Uri root, JsonElement item)
    {
        Uri link = new(Text(item, "@id"));
        return root.IsBaseOf(link) ? link : throw new FormatException($"Unexpected NuGet service link: {link}");
    }

    private static DateTimeOffset Timestamp(JsonElement item, string field) =>
        DateTimeOffset.Parse(Text(item, field), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    private static string Text(JsonElement item, string field) =>
        item.GetProperty(field).GetString() ?? throw new FormatException($"Missing NuGet field: {field}");

    public void Dispose() => client.Dispose();

    // Every version in an ID's registration, or null when nuget.org has no such ID.
    public async Task<RegistrationEntry[]?> Registration(string id, CancellationToken token = default)
    {
        try
        {
            List<RegistrationEntry> entries = [];
            await foreach (RegistrationEntry entry in ReadRegistration(id, token))
                entries.Add(entry);
            return [.. entries];
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    // A version's catalog creation time and size, or null when it has no package bytes.
    public async Task<CatalogFacts?> Catalog(RegistrationEntry entry, CancellationToken token = default)
    {
        using JsonDocument leafDocument = await GetJson(entry.CatalogLeaf, token);
        JsonElement leaf = leafDocument.RootElement;
        if (!leaf.TryGetProperty("packageSize", out JsonElement sizeElement) ||
            !sizeElement.TryGetInt64(out long size) || size <= 0)
            return null;
        return new(Timestamp(leaf, "created").ToUniversalTime(), size);
    }
}

internal sealed record RegistrationEntry(PackageIdentity Identity, Uri CatalogLeaf, bool Listed, (string Id, string Range)[] Dependencies);

internal sealed record CatalogFacts(DateTimeOffset Created, long Size);
