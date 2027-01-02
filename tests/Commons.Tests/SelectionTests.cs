using NuGetChecksumCommons;
using Xunit;

public sealed class SelectionTests
{
    // An app pins two libraries. One has a stable tip, the other only prereleases. Their
    // dependencies name lower bounds that exist, one that is missing, and one with no lower bound.
    [Fact]
    public async Task ClosureTakesTipsThenEachDependencyAtItsExactLowerBound()
    {
        Graph graph = new()
        {
            ["app.logging"] =
            [
                ("1.0.0", true, []),
                ("2.0.0", true, [("App.Abstractions", "[1.1.0, )")]),
                ("2.1.0-beta", true, []),
                ("3.0.0", false, []),
            ],
            ["app.preview"] = [("0.1.0-alpha", true, []), ("0.2.0-alpha", true, [("app.logging", "1.0.0")])],
            ["app.abstractions"] =
            [
                ("1.0.0", true, []),
                ("1.1.0", false, [("app.primitives", "(1.0.0, )"), ("app.gone", "4.0.0"), ("app.core", "2.0.0")]),
                ("1.2.0", true, []),
            ],
            ["app.core"] = [("2.0.0", true, [])],
            ["app.gone"] = [("5.0.0", true, [])],
        };

        Selected selected = await Selection.Close(["app.logging", "app.preview"], graph, new DateOnly(2026, 1, 1));

        Assert.Equal(["app.logging 2.0.0", "app.preview 0.2.0-alpha"], selected.Tips.Select(Text));
        // An unlisted lower bound is still the version a dependencies.sum names.
        Assert.Equal(["app.abstractions 1.1.0", "app.core 2.0.0", "app.logging 1.0.0", "app.logging 2.0.0", "app.preview 0.2.0-alpha"],
            selected.Versions.Select(Text));
        Assert.Equal(2, selected.Rounds);
        Assert.Equal(5, selected.Edges);
        Assert.Equal(["app.gone 4.0.0 lower-bound-missing", "app.primitives (1.0.0, ) no-lower-bound"],
            selected.Unresolved.Select(u => $"{u.DependencyId} {u.Range} {u.Reason}"));

        static string Text(SelectedVersion v) => $"{v.Identity.Id} {v.Identity.Version}";
    }

    private sealed class Graph : Dictionary<string, (string Version, bool Listed, (string Id, string Range)[] Dependencies)[]>, IPackageGraph
    {
        public Task<RegistrationEntry[]?> Registration(string id) =>
            Task.FromResult(TryGetValue(id, out var versions)
                ? versions.Select(v => new RegistrationEntry(PackageIdentity.Parse(id, v.Version), new Uri($"https://example.test/{id}/{v.Version}"), v.Listed, v.Dependencies)).ToArray()
                : null);

        public Task<CatalogFacts?> Catalog(RegistrationEntry entry) =>
            Task.FromResult<CatalogFacts?>(new(new DateTimeOffset(2025, 6, 1, 0, 0, 0, TimeSpan.Zero), 100));
    }
}
