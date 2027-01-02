using System.Collections.Concurrent;
using NuGet.Versioning;

namespace NuGetChecksumCommons;

// What the selection needs from NuGet, so it can be tested without the network.
internal interface IPackageGraph
{
    Task<RegistrationEntry[]?> Registration(string id);
    Task<CatalogFacts?> Catalog(RegistrationEntry entry);
}

// A dependency the closure could not follow: the range has no inclusive lower bound,
// or the lower-bound version is not on nuget.org with package bytes by the selection day.
internal sealed record Unresolved(PackageIdentity From, string DependencyId, string Range, string Reason);

internal sealed record SelectedVersion(PackageIdentity Identity, CatalogFacts Facts, int Round);

internal sealed record Selected(
    SelectedVersion[] Tips,
    string[] PinnedWithoutTip,
    SelectedVersion[] Versions,
    int Rounds,
    int Edges,
    Unresolved[] Unresolved);

// The package set: the tip version of each pinned package, and the dependencies of those
// versions at the lower bound of each range, repeated until nothing new is added.
internal static class Selection
{
    public const string InputPath = "inputs/package-versions.tsv";
    public const string PlaintextPath = "cache/package-versions.tsv";
    public const string UnresolvedPath = "cache/unresolved.tsv";
    public const string InputHeader = "sha512:package key";

    public static async Task<Selected> Close(IReadOnlyCollection<string> pinned, IPackageGraph graph, DateOnly through)
    {
        ConcurrentDictionary<string, Task<RegistrationEntry[]?>> registrations = new(StringComparer.Ordinal);
        ConcurrentDictionary<PackageIdentity, Task<CatalogFacts?>> facts = new();
        Task<RegistrationEntry[]?> Versions(string id) => registrations.GetOrAdd(id, graph.Registration);

        // Available: has package bytes and was created on or before the last day covered.
        async Task<CatalogFacts?> Available(RegistrationEntry entry)
        {
            CatalogFacts? catalog = await facts.GetOrAdd(entry.Identity, _ => graph.Catalog(entry));
            return catalog is not null && DateOnly.FromDateTime(catalog.Created.UtcDateTime) <= through ? catalog : null;
        }

        // The tip is the latest listed stable version, or the latest listed prerelease when there is no stable one.
        SelectedVersion?[] tips = await Task.WhenAll(pinned.Select(async id =>
        {
            var listed = (await Versions(id) ?? []).Where(e => e.Listed)
                .Select(e => (Entry: e, Version: NuGetVersion.Parse(e.Identity.Version)))
                .OrderByDescending(v => v.Version).ToArray();
            foreach (bool prerelease in new[] { false, true })
            {
                foreach (var candidate in listed.Where(v => v.Version.IsPrerelease == prerelease))
                {
                    if (await Available(candidate.Entry) is CatalogFacts catalog)
                        return new SelectedVersion(candidate.Entry.Identity, catalog, 0);
                }
            }
            return null;
        }));

        Dictionary<PackageIdentity, SelectedVersion> selected = [];
        List<SelectedVersion> frontier = [];
        foreach (SelectedVersion tip in tips.OfType<SelectedVersion>())
        {
            if (selected.TryAdd(tip.Identity, tip))
                frontier.Add(tip);
        }

        ConcurrentBag<Unresolved> unresolved = [];
        int rounds = 0, edges = 0;
        while (frontier.Count > 0)
        {
            int round = rounds + 1;
            (PackageIdentity From, (string Id, string Range) Dependency, SelectedVersion? Found)[][] resolved =
                await Task.WhenAll(frontier.Select(async from =>
                {
                    RegistrationEntry entry = (await Versions(from.Identity.Id))!.Single(e => e.Identity == from.Identity);
                    return await Task.WhenAll(entry.Dependencies.Select(async dependency =>
                        (from.Identity, dependency, await LowerBound(from.Identity, dependency, round))));
                }));

            frontier = [];
            foreach (var (_, _, found) in resolved.SelectMany(r => r))
            {
                edges++;
                if (found is not null && selected.TryAdd(found.Identity, found))
                    frontier.Add(found);
            }
            if (frontier.Count > 0)
                rounds = round;
        }

        return new(
            [.. tips.OfType<SelectedVersion>().OrderBy(t => t.Identity.Id, StringComparer.Ordinal)],
            [.. pinned.Where((_, i) => tips[i] is null).Order(StringComparer.Ordinal)],
            [.. selected.Values.OrderBy(v => v.Identity.Id, StringComparer.Ordinal).ThenBy(v => v.Identity.Version, StringComparer.Ordinal)],
            rounds,
            edges,
            [.. unresolved.Distinct().OrderBy(u => u.DependencyId, StringComparer.Ordinal).ThenBy(u => u.Range, StringComparer.Ordinal)
                .ThenBy(u => u.From.Id, StringComparer.Ordinal).ThenBy(u => u.From.Version, StringComparer.Ordinal)]);

        // The version a dependencies.sum entry names: the inclusive lower bound of the range, exactly.
        async Task<SelectedVersion?> LowerBound(PackageIdentity from, (string Id, string Range) dependency, int round)
        {
            string id;
            try { id = PackageIdentity.NormalizeId(dependency.Id); }
            catch (FormatException) { return Fail(dependency.Id, "invalid-id"); }
            if (dependency.Range.Length == 0 || !VersionRange.TryParse(dependency.Range, out VersionRange? range))
                return Fail(id, "no-lower-bound");
            if (!range.HasLowerBound || !range.IsMinInclusive)
                return Fail(id, "no-lower-bound");

            PackageIdentity identity = PackageIdentity.Parse(id, range.MinVersion!.ToNormalizedString());
            RegistrationEntry? entry = (await Versions(id) ?? []).SingleOrDefault(e => e.Identity == identity);
            if (entry is null)
                return Fail(id, "lower-bound-missing");
            if (await Available(entry) is not CatalogFacts catalog)
                return Fail(id, "lower-bound-unavailable");
            return new(identity, catalog, round);

            SelectedVersion? Fail(string dependencyId, string reason)
            {
                unresolved.Add(new(from, dependencyId, dependency.Range, reason));
                return null;
            }
        }
    }

    public static byte[] InputBytes(IEnumerable<PackageIdentity> versions) =>
        Hashing.Utf8Lines([InputHeader, .. versions
            .Select(v => $"sha512:{Format.PackageKey(v)}")
            .Order(StringComparer.Ordinal)]);

    // The previous plaintext selection, if this machine has one, without checking it against the input.
    private static PackageIdentity[] ReadPlaintext() => !File.Exists(PlaintextPath) ? [] :
        [.. File.ReadAllLines(PlaintextPath).Skip(1).Select(line => line.Split('\t'))
            .Select(fields => fields.Length == 2 ? PackageIdentity.ParseNormalized(fields[0], fields[1])
                : throw new FormatException($"{PlaintextPath}: invalid row"))];

    // The selected versions in plaintext, checked against the hashed input.
    public static PackageIdentity[] Read()
    {
        if (!File.Exists(PlaintextPath))
            throw new FileNotFoundException($"Run `commons select` to recreate {PlaintextPath}.");
        string[] lines = File.ReadAllLines(PlaintextPath);
        if (lines.Length == 0 || lines[0] != "id\tversion")
            throw new FormatException($"{PlaintextPath}: invalid header");
        PackageIdentity[] versions = [.. lines.Skip(1).Select(line =>
        {
            string[] fields = line.Split('\t');
            return fields.Length == 2 ? PackageIdentity.ParseNormalized(fields[0], fields[1])
                : throw new FormatException($"{PlaintextPath}: invalid row {line}");
        })];
        if (!File.Exists(InputPath) || !InputBytes(versions).AsSpan().SequenceEqual(File.ReadAllBytes(InputPath)))
            throw new FormatException($"{PlaintextPath} does not match {InputPath}");
        return versions;
    }

    public static async Task<PackageIdentity[]> Select(DateOnly through)
    {
        string[] pinned = [.. CommonsData.ReadRanking().Select(r => r.Id)];
        HashSet<string> pinnedSet = new(pinned, StringComparer.Ordinal);
        using NuGetSource source = await NuGetSource.Connect();
        Selected result = await Close(pinned, new SourceGraph(source), through);

        // The set only grows: a version selected before stays, even when no tip needs it any more, because
        // the commons keeps what it has recorded. Only the local plaintext list can carry them forward.
        HashSet<PackageIdentity> chosen = [.. result.Versions.Select(v => v.Identity)];
        PackageIdentity[] kept = [.. ReadPlaintext().Where(v => !chosen.Contains(v))];
        SelectedVersion[] versions = [.. result.Versions, .. kept.Select(v => new SelectedVersion(v, new(DateTimeOffset.MinValue, 0), -1))];
        versions = [.. versions.OrderBy(v => v.Identity.Id, StringComparer.Ordinal).ThenBy(v => v.Identity.Version, StringComparer.Ordinal)];

        File.WriteAllBytes(InputPath, InputBytes(versions.Select(v => v.Identity)));
        File.WriteAllLines(PlaintextPath, ["id\tversion", .. versions.Select(v => $"{v.Identity.Id}\t{v.Identity.Version}")]);
        File.WriteAllLines(UnresolvedPath, ["reason\tdependency\trange\tfrom", .. result.Unresolved
            .Select(u => $"{u.Reason}\t{u.DependencyId}\t{u.Range}\t{u.From.Id} {u.From.Version}")]);

        int fromClosure = versions.Count(v => v.Round > 0);
        SelectedVersion[] resolved = [.. versions.Where(v => v.Round >= 0)];
        Console.WriteLine($"""
            Package set through {Hashing.Date(through)} UTC
              pinned packages with a tip:        {result.Tips.Length:N0} of {pinned.Length:N0}
              tips that are prerelease:          {result.Tips.Count(t => NuGetVersion.Parse(t.Identity.Version).IsPrerelease):N0}
              versions added by the closure:     {fromClosure:N0}
                of pinned IDs:                   {versions.Count(v => v.Round > 0 && pinnedSet.Contains(v.Identity.Id)):N0}
                of other IDs:                    {versions.Count(v => v.Round > 0 && !pinnedSet.Contains(v.Identity.Id)):N0}
              closure rounds:                    {result.Rounds:N0}
              kept from the previous selection:  {kept.Length:N0}
              versions in the set:               {versions.Length:N0}
              distinct IDs:                      {versions.Select(v => v.Identity.Id).Distinct().Count():N0}
              dependency edges followed:         {result.Edges:N0}
              unresolved dependencies:           {result.Unresolved.Length:N0} ({string.Join(", ", result.Unresolved.GroupBy(u => u.Reason).OrderBy(g => g.Key).Select(g => $"{g.Key} {g.Count():N0}"))})
              catalog bytes (tips and closure):  {resolved.Sum(v => v.Facts.Size):N0}
              earliest creation:                 {(resolved.Length == 0 ? "-" : Hashing.Date(DateOnly.FromDateTime(resolved.Min(v => v.Facts.Created).UtcDateTime)))}
            Wrote {InputPath} (hashes), {PlaintextPath} and {UnresolvedPath} (plaintext, ignored).
            """);
        foreach (string id in result.PinnedWithoutTip)
            Console.WriteLine($"  no eligible tip: {id}");
        return [.. versions.Select(v => v.Identity)];
    }

    private sealed class SourceGraph(NuGetSource source) : IPackageGraph
    {
        public Task<RegistrationEntry[]?> Registration(string id) => source.Registration(id);
        public Task<CatalogFacts?> Catalog(RegistrationEntry entry) => source.Catalog(entry);
    }
}
