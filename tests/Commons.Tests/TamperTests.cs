using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using NuGetChecksumCommons;
using Xunit;

// Builds a small commons with the real CLI from real (tiny) package archives: genesis, a first root,
// one daily root, an empty day, a year boundary, a package that failed signature verification, one with
// no files.sum, and a late version. Then checks that both verifiers accept it, reject tampering, and
// enforce every rule of the one valid form.
public sealed class CommonsFixture : IDisposable
{
    public string Directory { get; } = Path.Combine(Path.GetTempPath(), "commons-fixture-" + Guid.NewGuid().ToString("N"));

    public static readonly (string Id, string Version, string Created)[] Versions =
    [
        ("fixture.p0000", "1.0.0", "2025-12-30T08:00:00+00:00"),
        ("fixture.p0001", "1.0.0", "2025-12-30T09:00:00+00:00"),
        ("fixture.p0000", "2.0.0-beta.1", "2026-01-01T10:00:00+00:00"),
        ("fixture.p0002", "1.0.0", "2026-01-01T12:00:00+00:00"),
        ("fixture.p0001", "1.1.0-rc.1", "2026-01-02T10:00:00+00:00"),
        ("fixture.dependency", "3.0.0", "2025-12-31T10:00:00+00:00"),
        // Seen only after its day was published, so it is filed in the first new day.
        ("fixture.p0003", "0.9.0", "2025-12-29T10:00:00+00:00"),
        // Lists one name twice with different bytes, so it has no files.sum.
        ("fixture.p0004", "1.0.0", "2026-01-02T11:00:00+00:00"),
    ];

    public CommonsFixture()
    {
        System.IO.Directory.CreateDirectory(Path.Combine(Directory, "cache"));
        File.WriteAllLines(Path.Combine(Directory, "cache", "top-packages.tsv"),
            ["id\ttotal_downloads\tfetched_utc", .. Enumerable.Range(0, 1_200).Select(i => $"fixture.p{i:D4}\t{1_200 - i}\t2026-01-01")]);
        File.WriteAllText(Path.Combine(Directory, "cache", "validation-failures.jsonl"),
            """{"id":"fixture.p0002","version":"1.0.0","created":"2026-01-01T12:00:00+00:00","checkedUtc":"2026-01-02T00:00:00+00:00","sdk":"test","stage":"signature","codes":["NU3012"],"output":"test"}""" + "\n");

        PackageIdentity[] selected = [.. Versions.Select(v => PackageIdentity.Parse(v.Id, v.Version))];
        System.IO.Directory.CreateDirectory(Path.Combine(Directory, "inputs"));
        File.WriteAllBytes(Path.Combine(Directory, Selection.InputPath), Selection.InputBytes(selected));
        File.WriteAllLines(Path.Combine(Directory, Selection.PlaintextPath),
            ["id\tversion", .. selected.Select(v => $"{v.Id}\t{v.Version}")]);
        Dictionary<string, byte[]> archives = [];
        foreach ((string id, string version, _) in Versions)
        {
            byte[] archive = Archive(id, version);
            archives[$"{id}/{version}"] = archive;
            string archivePath = Path.Combine(Directory, Fetch.ArchivePath(PackageIdentity.Parse(id, version)));
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(archivePath)!);
            File.WriteAllBytes(archivePath, archive);
            string path = Path.Combine(Directory, "cache", "digests", id, version + ".json");
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string package = $"\"bytes\":{archive.Length},\"sha512\":\"{Convert.ToHexStringLower(SHA512.HashData(archive))}\",\"sha3_512\":\"{Convert.ToHexStringLower(Sha3_512Hasher.Hash(archive))}\",";
            try
            {
                byte[] list = FilesSum.Generate(new MemoryStream(archive), PackageIdentity.Parse(id, version));
                File.WriteAllText(path, "{" + package + $"\"filesSumBytes\":{list.Length},\"filesSumSha512\":\"{Convert.ToHexStringLower(SHA512.HashData(list))}\",\"filesSumSha3_512\":\"{Convert.ToHexStringLower(Sha3_512Hasher.Hash(list))}\"}}");
            }
            catch (FormatException)
            {
                File.WriteAllText(path, "{" + package + "\"filesSumError\":\"listed twice with different bytes\"}");
            }
        }

        GenesisInventory = Inventory([.. Versions[..4], Versions[5]], "2026-01-01");
        DailyInventory = Inventory(Versions, "2026-01-02");
        Tools.Commons(Directory, "init-test-keys");
        // The genesis build sees only part of the selection; the daily build sees all of it.
        File.WriteAllText(Path.Combine(Directory, "cache", "inventory.json"), GenesisInventory);
        WriteSelection(Directory, [.. Versions[..4], Versions[5]]);
        Tools.Commons(Directory, "build");
        File.WriteAllText(Path.Combine(Directory, "cache", "inventory.json"), DailyInventory);
        WriteSelection(Directory, Versions);
        Tools.Commons(Directory, "build");

        string Inventory((string Id, string Version, string Created)[] chosen, string through)
        {
            string entries = string.Join(",", chosen.Select(v =>
            {
                byte[] package = archives[$"{v.Id}/{v.Version}"];
                return $$"""{"id":"{{v.Id}}","version":"{{v.Version}}","created":"{{v.Created}}","size":{{package.Length}},"catalogSha512":"{{Convert.ToBase64String(SHA512.HashData(package))}}","packageHashAlgorithm":"SHA512"}""";
            }));
            return $$"""{"through":"{{through}}","versions":[{{entries}}]}""";
        }
    }

    public static void WriteSelection(string directory, (string Id, string Version, string Created)[] chosen)
    {
        PackageIdentity[] selected = [.. chosen.Select(v => PackageIdentity.Parse(v.Id, v.Version))];
        File.WriteAllBytes(Path.Combine(directory, Selection.InputPath), Selection.InputBytes(selected));
        File.WriteAllLines(Path.Combine(directory, Selection.PlaintextPath),
            ["id\tversion", .. selected.Select(v => $"{v.Id}\t{v.Version}")]);
    }

    // A small package with the shapes that matter for files.sum: a mixed-case nuspec, packaging
    // files, a directory entry, a space and a non-ASCII name, and entries out of byte order.
    private static byte[] Archive(string id, string version)
    {
        string display = string.Join('.', id.Split('.').Select(part => char.ToUpperInvariant(part[0]) + part[1..]));
        using MemoryStream stream = new();
        using (ZipArchive zip = new(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Add(string name, string text)
            {
                using StreamWriter writer = new(zip.CreateEntry(name).Open(), new UTF8Encoding(false));
                writer.Write(text);
            }
            Add("_rels/.rels", "rels");
            Add($"{display}.nuspec", $"""<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>{display}</id><version>{version.ToUpperInvariant()}</version></metadata></package>""");
            zip.CreateEntry("lib/");
            Add("lib/net8.0/Fixture.dll", $"library {id} {version}");
            Add("content/a b.txt", "space");
            Add("content/Ünicode.txt", "unicode");
            Add("Zed.txt", "upper case sorts first");
            Add("[Content_Types].xml", "types");
            if (id == "fixture.p0004")
            {
                Add("icon.png", "one");
                Add("icon.png", "two");
            }
        }
        return stream.ToArray();
    }

    public string GenesisInventory { get; }

    public string DailyInventory { get; }

    public void Dispose() => System.IO.Directory.Delete(Directory, recursive: true);
}

public sealed class TamperTests(CommonsFixture fixture) : IClassFixture<CommonsFixture>, IDisposable
{
    private string? copy;

    [Fact]
    public void BothVerifiersAcceptTheUntouchedCommons()
    {
        string copy = Copy();
        Assert.Equal(0, Tools.Run("dotnet", copy, Tools.CommonsDll, "verify").ExitCode);
        Assert.Equal(0, Tools.Run("python3", copy, Tools.VerifyPy).ExitCode);
        string Find(string id, string version) => Tools.Run("dotnet", copy, Tools.CommonsDll, "find", id, version).Output;

        Assert.StartsWith("2025-12-31\tsha512:", Find("fixture.dependency", "3.0.0"));
        // Filed late, in the first day after the first root.
        Assert.StartsWith("2026-01-02\t", Find("fixture.p0003", "0.9.0"));
        Assert.EndsWith("files.sum none", Find("fixture.p0004", "1.0.0").Trim());
        // A signature failure keeps its lines, and is listed in the report outside the chain.
        Assert.StartsWith("2026-01-01\t", Find("fixture.p0002", "1.0.0"));
        string key = "sha512:" + Format.PackageKey(PackageIdentity.Parse("fixture.p0002", "1.0.0"));
        Assert.Equal(["checked\tday\tpackage key\treason", $"2026-01-02\t2026-01-01\t{key}\tNU3012"],
            File.ReadAllLines(Path.Combine(copy, Manifest.SignatureReportPath)));
        // The first day file is the quiet day's shape or has packages; the genesis file is the contract line and two spine lines.
        Assert.Equal(3, File.ReadAllLines(Path.Combine(copy, "genesis.txt")).Length);
        Assert.Equal(3, File.ReadAllLines(Path.Combine(copy, "2025", "2025-12-31.txt")).Length - 5);
    }

    [Fact]
    public void TheChainChecksWithAHashToolAlone()
    {
        string copy = Copy();
        // (tail -n 2 <day before>; head -n -2 <day>) | sha512sum, for every day, starting from genesis.txt.
        string previous = "genesis.txt";
        foreach (string day in System.IO.Directory.GetFiles(copy, "*.txt", SearchOption.AllDirectories)
            .Select(p => Path.GetRelativePath(copy, p).Replace('\\', '/'))
            .Where(p => System.Text.RegularExpressions.Regex.IsMatch(p, @"^[0-9]{4}/")).Order(StringComparer.Ordinal))
        {
            (int exitCode, string output) = Tools.Run("sh", copy, "-c", $"(tail -n 2 {previous}; head -n -2 {day}) | sha512sum | cut -d' ' -f1");
            Assert.Equal(0, exitCode);
            Assert.Equal("spine sha512:" + output.Trim(), File.ReadAllLines(Path.Combine(copy, day))[^1]);
            previous = day;
        }
    }

    [Fact]
    public void PythonRebuildsEveryFilesSumFromItsArchive()
    {
        string copy = Copy();
        string[] archives = [.. CommonsFixture.Versions.Select(v => Fetch.ArchivePath(PackageIdentity.Parse(v.Id, v.Version)))];

        (int exitCode, string output) = Tools.Run("python3", copy, [Tools.VerifyPy, "--package", .. archives]);

        Assert.True(exitCode == 0, output);
        Assert.Contains($"{archives.Length} match, 0 do not", output);
    }

    [Fact]
    public void BuildRefusesASelectionThatDoesNotMatchItsHashedInput()
    {
        string copy = Copy();
        File.WriteAllText(Path.Combine(copy, Selection.PlaintextPath), "id\tversion\nfixture.dependency\t3.0.1\n");

        (int exitCode, string output) = Tools.Run("dotnet", copy, Tools.CommonsDll, "build");

        Assert.NotEqual(0, exitCode);
        Assert.Contains("does not match inputs/package-versions.tsv", output);
    }

    [Fact]
    public void HistoryAcceptsTheFirstRootCommitThenDailyCommits()
    {
        string repo = Copy();
        foreach (string data in new[] { "2025", "2026", "roots" })
            System.IO.Directory.Delete(Path.Combine(repo, data), recursive: true);
        foreach (string file in System.IO.Directory.GetFiles(repo).Where(f => Path.GetFileName(f).StartsWith("root.txt", StringComparison.Ordinal) || Path.GetFileName(f) == "genesis.txt"))
            File.Delete(file);
        File.Delete(Path.Combine(repo, Manifest.SignatureReportPath));
        File.WriteAllText(Path.Combine(repo, ".gitignore"), "/cache/\n/.private/\n");
        Tools.Git(repo, "init", "--quiet", "--object-format=sha256");
        Tools.Git(repo, "config", "user.name", "test");
        Tools.Git(repo, "config", "user.email", "test@example.com");
        Tools.Git(repo, "add", ".");
        Tools.Git(repo, "commit", "--quiet", "-m", "Tools and keys");

        File.WriteAllText(Path.Combine(repo, "cache", "inventory.json"), fixture.GenesisInventory);
        CommonsFixture.WriteSelection(repo, [.. CommonsFixture.Versions[..4], CommonsFixture.Versions[5]]);
        Tools.Git(repo, "add", "inputs");
        Tools.Git(repo, "commit", "--quiet", "-m", "First selection");
        Tools.Commons(repo, "publish");
        File.WriteAllText(Path.Combine(repo, "cache", "inventory.json"), fixture.DailyInventory);
        CommonsFixture.WriteSelection(repo, CommonsFixture.Versions);
        Tools.Git(repo, "add", "inputs");
        Tools.Git(repo, "commit", "--quiet", "-m", "Daily selection");
        Tools.Commons(repo, "publish");

        (int exitCode, string output) = Tools.Run("dotnet", repo, Tools.CommonsDll, "verify-history");
        Assert.True(exitCode == 0, output);
        Assert.Contains("Verified 2 data commits", output);
        Assert.Equal(0, Tools.Run("dotnet", repo, Tools.CommonsDll, "verify").ExitCode);
    }

    [Theory]
    [InlineData("flipped-byte", "spine lines do not match")]
    [InlineData("dropped-package", "spine lines do not match")]
    [InlineData("reordered-packages", "out of order or duplicated")]
    [InlineData("root-from-another-day", "spine lines")]
    [InlineData("missing-signature", "")]
    [InlineData("stale-root-copy", "root.txt")]
    [InlineData("another-origin", "origin")]
    public void BothVerifiersRejectTampering(string tamper, string reason)
    {
        string copy = Copy();
        string day = Path.Combine(copy, "2025", "2025-12-31.txt");
        string[] lines = File.ReadAllLines(day);
        switch (tamper)
        {
            case "flipped-byte":
                byte[] bytes = File.ReadAllBytes(day);
                // The last hex digit of the first package's sha3-512 line.
                int offset = Array.IndexOf(bytes, (byte)'\n', Array.IndexOf(bytes, (byte)'\n', Array.IndexOf(bytes, (byte)'\n') + 1) + 1) - 1;
                bytes[offset] = (byte)(bytes[offset] == (byte)'f' ? 'e' : 'f');
                File.WriteAllBytes(day, bytes);
                break;
            case "dropped-package":
                File.WriteAllLines(Path.Combine(copy, "2026", "2026-01-01.txt"), File.ReadAllLines(Path.Combine(copy, "2026", "2026-01-01.txt")).Where((_, i) => i is 0 or > 5));
                break;
            case "reordered-packages":
                // The day 2026-01-01 has two packages of five lines each.
                string latest = Path.Combine(copy, "2026", "2026-01-01.txt");
                string[] late = File.ReadAllLines(latest);
                File.WriteAllLines(latest, [late[0], .. late[6..11], .. late[1..6], .. late[11..]]);
                break;
            case "root-from-another-day":
                // A validly signed root that carries the spine lines of the day before.
                string root = Path.Combine(copy, "roots", "2026", "2026-01-02.txt");
                string before = string.Concat(File.ReadAllLines(Path.Combine(copy, "2026", "2026-01-01.txt"))[^2..].Select(l => l + "\n"));
                File.WriteAllText(root, "# nuget-commons-root/v1\ndate:2026-01-02\n" + before);
                Tools.SignAndPublish(copy, root);
                break;
            case "missing-signature":
                File.Delete(Path.Combine(copy, "roots", "2026", "2026-01-02.txt.sig-slh-dsa-shake-256s"));
                break;
            case "stale-root-copy":
                foreach (string file in System.IO.Directory.GetFiles(Path.Combine(copy, "roots", "2026"), "2026-01-01.txt*"))
                    File.Copy(file, Path.Combine(copy, Path.GetFileName(file).Replace("2026-01-01.txt", "root.txt")), overwrite: true);
                break;
            case "another-origin":
                Spine other = Format.GenesisSpine("log.example.org");
                File.WriteAllText(Path.Combine(copy, "genesis.txt"), "# nuget-commons-day/v1\n" + other.Text);
                break;
        }

        (int csharp, string csharpOutput) = Tools.Run("dotnet", copy, Tools.CommonsDll, "verify");
        (int python, string pythonOutput) = Tools.Run("python3", copy, Tools.VerifyPy);
        Assert.True(csharp != 0 && csharpOutput.Contains(reason, StringComparison.Ordinal), csharpOutput);
        Assert.True(python != 0 && pythonOutput.Contains(reason, StringComparison.Ordinal), pythonOutput);
    }

    // Each rule of the one valid form, broken in the latest day file (or root). The day's spine lines and
    // the root are recomputed and re-signed, so that only the rule is wrong. Both verifiers must reject it.
    [Theory]
    [InlineData("byte-order-mark", "byte order mark")]
    [InlineData("carriage-return", "CR")]
    [InlineData("no-final-lf", "does not end with LF")]
    [InlineData("two-final-lf", "blank line")]
    [InlineData("invalid-utf8", "UTF-8")]
    [InlineData("double-space", "single spaces")]
    [InlineData("leading-space", "single spaces")]
    [InlineData("trailing-space", "single spaces")]
    [InlineData("upper-case-hex", "lower-case hex")]
    [InlineData("short-digest", "lower-case hex")]
    [InlineData("size-leading-zero", "leading zeros")]
    [InlineData("size-sign", "leading zeros")]
    [InlineData("blank-line", "blank line")]
    [InlineData("comment-line", "comment line")]
    // A repeated package reads as one package with ten lines.
    [InlineData("duplicate-package", "five lines, or four with files.sum none")]
    [InlineData("wrong-key-order", "out of order")]
    [InlineData("packages-out-of-order", "out of order or duplicated")]
    [InlineData("first-line-with-a-field", "first line must be exactly")]
    [InlineData("package-with-three-lines", "five lines, or four with files.sum none")]
    [InlineData("none-beside-a-digest", "five lines, or four with files.sum none")]
    [InlineData("none-on-the-package", "only the files.sum target can be none")]
    [InlineData("version-in-clear-text", "single spaces")]
    [InlineData("missing-spine-line", "missing spine line")]
    [InlineData("spine-lines-out-of-order", "missing spine line")]
    [InlineData("spine-without-the-contract-line", "spine lines do not match")]
    [InlineData("root-first-line-with-a-field", "first line must be exactly")]
    public void BothVerifiersRejectEveryBreakOfTheOneValidForm(string rule, string reason)
    {
        string copy = Copy();
        string dayPath = Path.Combine(copy, "2026", "2026-01-02.txt");
        string rootPath = Path.Combine(copy, "roots", "2026", "2026-01-02.txt");
        // The latest day has three packages: five lines, five lines, and four with files.sum none.
        string[] lines = File.ReadAllLines(dayPath)[..^2];
        string Body(IEnumerable<string> body) => string.Concat(body.Select(l => l + "\n"));
        string Replace(int index, string line) => Body(lines.Select((l, i) => i == index ? line : l));
        int none = Array.FindIndex(lines, l => l.EndsWith(" none", StringComparison.Ordinal));
        // Each package's lines, as a range, in file order; and the first package with five lines.
        Range[] packages = [.. lines.Select((l, i) => (Key: l.Length > 135 ? l[..135] : l, Index: i)).Skip(1)
            .GroupBy(l => l.Key).Select(g => new Range(g.First().Index, g.Last().Index + 1))];
        Range full = packages.First(r => r.End.Value - r.Start.Value == 5);
        int fullEnd = full.End.Value;
        string body = Body(lines);
        Func<byte[], byte[]> file = bytes => bytes;
        switch (rule)
        {
            case "byte-order-mark": file = bytes => [0xEF, 0xBB, 0xBF, .. bytes]; break;
            case "carriage-return": body = body.Replace("\n", "\r\n"); break;
            case "no-final-lf": file = bytes => bytes[..^1]; break;
            case "two-final-lf": file = bytes => [.. bytes, (byte)'\n']; break;
            case "invalid-utf8":
                file = bytes =>
                {
                    bytes[Encoding.UTF8.GetByteCount(lines[0] + "\nsha512:")] = 0xFF;
                    return bytes;
                };
                break;
            case "double-space": body = Replace(1, lines[1].Replace(" size:", "  size:")); break;
            case "leading-space": body = Replace(1, " " + lines[1]); break;
            case "trailing-space": body = Replace(1, lines[1] + " "); break;
            case "upper-case-hex": body = Replace(3, lines[3][..^128] + lines[3][^128..].ToUpperInvariant()); break;
            case "short-digest": body = Replace(3, lines[3][..^1]); break;
            case "size-leading-zero": body = Replace(1, lines[1].Replace("size:", "size:0")); break;
            case "size-sign": body = Replace(1, lines[1].Replace("size:", "size:+")); break;
            case "blank-line": body = Body([lines[0], "", .. lines[1..]]); break;
            case "comment-line": body = Body([lines[0], "# note", .. lines[1..]]); break;
            case "duplicate-package": body = Body([lines[0], .. lines[packages[0]], .. lines[1..]]); break;
            case "wrong-key-order": body = Body([lines[0], lines[1], lines[3], lines[2], .. lines[4..]]); break;
            case "packages-out-of-order": body = Body([lines[0], .. lines[packages[1]], .. lines[packages[0]], .. lines[packages[1].End..]]); break;
            case "first-line-with-a-field": body = Replace(0, lines[0] + " 2026-01-02"); break;
            case "package-with-three-lines": body = Body(lines.Where((_, i) => i != fullEnd - 1 && i != fullEnd - 2)); break;
            case "none-beside-a-digest":
                body = Body([.. lines[..fullEnd], lines[fullEnd - 1][..lines[fullEnd - 1].LastIndexOf(' ')] + " none", .. lines[fullEnd..]]);
                break;
            case "none-on-the-package": body = Replace(none - 1, lines[none - 1][..lines[none - 1].LastIndexOf(' ')] + " none"); break;
            case "version-in-clear-text": body = Body(lines.Select((l, i) => i == 0 ? l : l.Insert(7 + 128, " 1.0.0"))); break;
            case "missing-spine-line": file = bytes => bytes[..(Array.LastIndexOf(bytes, (byte)'\n', bytes.Length - 2) + 1)]; break;
            case "spine-lines-out-of-order":
                file = bytes =>
                {
                    string[] all = Encoding.UTF8.GetString(bytes).Split('\n')[..^1];
                    return Encoding.UTF8.GetBytes(string.Concat(all[..^2].Append(all[^1]).Append(all[^2]).Select(l => l + "\n")));
                };
                break;
            case "root-first-line-with-a-field":
                File.WriteAllText(rootPath, File.ReadAllText(rootPath).Replace("# nuget-commons-root/v1\n", "# nuget-commons-root/v1 2026-01-02\n"));
                Tools.SignAndPublish(copy, rootPath);
                break;
        }

        if (!rule.StartsWith("root-", StringComparison.Ordinal))
            Tools.Relink(copy, dayPath, Encoding.UTF8.GetBytes(body), file, withoutContractLine: rule == "spine-without-the-contract-line");

        (int csharp, string csharpOutput) = Tools.Run("dotnet", copy, Tools.CommonsDll, "verify");
        (int python, string pythonOutput) = Tools.Run("python3", copy, Tools.VerifyPy);
        Assert.True(csharp != 0 && csharpOutput.Contains(reason, StringComparison.Ordinal), csharpOutput);
        Assert.True(python != 0 && pythonOutput.Contains(reason, StringComparison.Ordinal), pythonOutput);
    }

    public void Dispose()
    {
        if (copy is not null)
            System.IO.Directory.Delete(copy, recursive: true);
    }

    private string Copy()
    {
        copy = fixture.Directory + "-" + Guid.NewGuid().ToString("N");
        foreach (string file in System.IO.Directory.GetFiles(fixture.Directory, "*", SearchOption.AllDirectories))
        {
            string target = Path.Combine(copy, Path.GetRelativePath(fixture.Directory, file));
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
        return copy;
    }
}

internal static class Tools
{
    public static string CommonsDll { get; } = Path.Combine(AppContext.BaseDirectory, "commons.dll");

    public static string VerifyPy { get; } = FindRepositoryFile(Path.Combine("tools", "verify.py"));

    public static void Commons(string directory, params string[] arguments)
    {
        (int exitCode, string output) = Run("dotnet", directory, [CommonsDll, .. arguments]);
        if (exitCode != 0)
            throw new InvalidOperationException($"commons {string.Join(' ', arguments)} failed: {output}");
    }

    public static void Git(string directory, params string[] arguments)
    {
        (int exitCode, string output) = Run("git", directory, arguments);
        if (exitCode != 0)
            throw new InvalidOperationException($"git {string.Join(' ', arguments)} failed: {output}");
    }

    public static void Sign(string directory, string root)
    {
        foreach (string name in Signatures.Names)
        {
            string key = Path.Combine(directory, "keys", "test-private", name + ".pem");
            string signature = $"{root}.sig-{name}";
            string[] arguments = name == "rsa-3072"
                ? ["dgst", "-sha384", "-sign", key, "-out", signature, root]
                : ["pkeyutl", "-sign", "-inkey", key, "-in", root, "-out", signature];
            if (Run("openssl", directory, arguments).ExitCode != 0)
                throw new InvalidOperationException($"Could not sign {root} with {name}");
        }
    }

    // Signs a root with the test keys and copies it and its signatures to root.txt.
    public static void SignAndPublish(string directory, string root)
    {
        Sign(directory, root);
        foreach (string file in System.IO.Directory.GetFiles(Path.GetDirectoryName(root)!, Path.GetFileName(root) + "*"))
            File.Copy(file, Path.Combine(directory, Path.GetFileName(file).Replace(Path.GetFileName(root), "root.txt")), overwrite: true);
    }

    // Replaces the latest day file's body, recomputes its spine lines from the day before, applies a final
    // change to the whole file, and writes and signs a root for the recomputed spine.
    public static void Relink(string directory, string dayPath, byte[] body, Func<byte[], byte[]> file, bool withoutContractLine = false)
    {
        DateOnly day = DateOnly.ParseExact(Path.GetFileNameWithoutExtension(dayPath), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        string[] before = File.ReadAllLines(Path.Combine(directory, Manifest.DayPath(day.AddDays(-1))));
        Spine previous = new(before[^2]["spine sha3-512:".Length..], before[^1]["spine sha512:".Length..]);
        byte[] hashed = withoutContractLine ? body[(body.AsSpan().IndexOf((byte)'\n') + 1)..] : body;
        Spine spine = Format.NextSpine(previous, hashed);
        File.WriteAllBytes(dayPath, file([.. body, .. Encoding.UTF8.GetBytes(spine.Text)]));
        string root = Path.Combine(directory, Manifest.RootPath(day));
        File.WriteAllBytes(root, Format.RootBytes(day, spine));
        SignAndPublish(directory, root);
    }

    public static (int ExitCode, string Output) Run(string program, string directory, params string[] arguments)
    {
        ProcessStartInfo start = new(program)
        {
            WorkingDirectory = directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);
        using Process process = Process.Start(start)!;
        Task<string> error = process.StandardError.ReadToEndAsync();
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, output + error.Result);
    }

    private static string FindRepositoryFile(string relative)
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            string candidate = Path.Combine(directory.FullName, relative);
            if (File.Exists(candidate))
                return candidate;
        }
        throw new FileNotFoundException(relative);
    }
}
