using System.IO.Compression;
using System.Text;
using NuGetChecksumCommons;
using Xunit;

public sealed class FormatTests
{
    [Theory]
    [InlineData("Newtonsoft.Json", "13.0.3",
        "0cebaf921dc29171183cdae2df4421e05454b4677b5890b574e52b6f1189143ac66886ea29470222e178a8edf737c9f074ef40bde0b66d502d9e0d81d7383b7f")]
    [InlineData("Example.Package", "2.0.0-RC.1+build",
        "81746e3a7b331f416b7575b6ae112213462b20e622b18c8ef94a541363def1a48d0a0d42d5320f93b4f4d0cdabded6641c7ab160ec91934b7fa8586048534d35")]
    public void PackageKeyMatchesThePublishedVectors(string id, string version, string key)
    {
        PackageIdentity parsed = PackageIdentity.Parse(id, version);
        Assert.Equal(key, Format.PackageKey(parsed));
    }

    [Fact]
    public void GenesisSpineIsTheOriginHashed()
    {
        Assert.Equal("057bfa45d37033d4bdfd2c6d3fbf5d4eaac89d4a1ae93eb860f27acf7a8e19d0d2b8a4ede3ac59c3a1a32f1b1e2f789a79f99fc5175332fef9be698f8f394b12",
            Format.GenesisSpine(Format.Origin).Sha512);
    }

    [Fact]
    public void DayFileSortsByKeyWithSpineLinesLast()
    {
        DayEntry Entry(char key, bool filesSum) => new(new(key, 128), 10, new('a', 128), new('b', 128),
            filesSum ? new('c', 128) : null, filesSum ? new('d', 128) : null);
        Spine genesis = Format.GenesisSpine(Format.Origin);

        byte[] bytes = Format.DayBytes([Entry('2', false), Entry('1', true)], genesis, out Spine spine);

        string one = new('1', 128), two = new('2', 128);
        Assert.Equal($"""
            # nuget-commons-day/v1
            sha512:{one} size:10
            sha512:{one} sha3-512:{new string('b', 128)}
            sha512:{one} sha512:{new string('a', 128)}
            sha512:{one}/files.sum sha3-512:{new string('d', 128)}
            sha512:{one}/files.sum sha512:{new string('c', 128)}
            sha512:{two} size:10
            sha512:{two} sha3-512:{new string('b', 128)}
            sha512:{two} sha512:{new string('a', 128)}
            sha512:{two}/files.sum none
            spine sha3-512:{spine.Sha3_512}
            spine sha512:{spine.Sha512}

            """.Replace("\r", ""), Encoding.UTF8.GetString(bytes));
        DayFile day = Format.ReadDay(bytes, "test");
        Assert.Equal(2, day.Entries.Length);
        Assert.Equal(spine, Format.NextSpine(genesis, day.Body));
    }

    [Fact]
    public void FilesSumListsEachNameOnceInByteOrder()
    {
        byte[] Zip(params string[] names)
        {
            using MemoryStream stream = new();
            using (ZipArchive zip = new(stream, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (string name in names)
                {
                    using Stream entry = zip.CreateEntry(name).Open();
                    if (!name.EndsWith('/'))
                        entry.Write("x"u8);
                }
            }
            return stream.ToArray();
        }
        PackageIdentity identity = PackageIdentity.Parse("Example.Package", "1.0.0");

        string text = Encoding.UTF8.GetString(FilesSum.Generate(new MemoryStream(Zip("lib/", "lib/a.dll", "Z.txt", "a b.txt", "Ü.txt")), identity));

        string[] paths = [.. text.Split('\n').Skip(1).Where(l => l.EndsWith(" size:1", StringComparison.Ordinal))
            .Select(l => l["example.package 1.0.0/".Length..l.LastIndexOf(' ')])];
        Assert.StartsWith("# nuget-checksum/v1\nexample.package 1.0.0/Z.txt size:1\nexample.package 1.0.0/Z.txt sha3-512:", text);
        Assert.Equal(["Z.txt", "a b.txt", "lib/a.dll", "Ü.txt"], paths);
        // A name listed twice with identical bytes is one file; with different bytes it is an error.
        Assert.Equal(FilesSum.Generate(new MemoryStream(Zip("icon.png")), identity),
            FilesSum.Generate(new MemoryStream(Zip("icon.png", "icon.png")), identity));
        using MemoryStream differing = new();
        using (ZipArchive zip = new(differing, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (byte content in "xy"u8.ToArray())
            {
                using Stream entry = zip.CreateEntry("icon.png").Open();
                entry.WriteByte(content);
            }
        }
        differing.Position = 0;
        Assert.Contains("listed twice with different bytes", Assert.Throws<FormatException>(() =>
            FilesSum.Generate(differing, identity)).Message);
        Assert.Contains("ASCII case", Assert.Throws<FormatException>(() =>
            FilesSum.Generate(new MemoryStream(Zip("README.md", "readme.md")), identity)).Message);
    }

    [Fact]
    public void DuplicatePackageSha512AcrossDifferentIdentitiesIsRejected()
    {
        const string first = "first.package 1.0.0";
        const string second = "second.package 2.0.0";

        FormatException error = Assert.Throws<FormatException>(() =>
            Manifest.EnsureUniquePackageSha512([
                (first, new string('a', 128)),
                (second, new string('a', 128))
            ]));

        Assert.Contains(first, error.Message);
        Assert.Contains(second, error.Message);
    }

    [Theory]
    [InlineData("genesis.txt", true)]
    [InlineData("2011/2011-01-07.txt", true)]
    [InlineData("root.txt", true)]
    [InlineData("root.txt.sig-rsa-3072", true)]
    [InlineData("roots/2011/2011-01-07.txt", true)]
    [InlineData("roots/2011/2011-01-07.txt.sig-slh-dsa-shake-256s", true)]
    [InlineData("reports/signature-failures.tsv", true)]
    [InlineData("roots/2011/2012-01-07.txt", false)]
    [InlineData("2011/2011-01-07.txt.sig-rsa-3072", false)]
    [InlineData("root.txt.sig-unknown", false)]
    [InlineData("2011/index.txt", false)]
    [InlineData("README.md", false)]
    public void PublishWorktreeAllowsOnlyGeneratedCommonsPaths(string path, bool expected)
    {
        Assert.Equal(expected, Manifest.IsGeneratedDataPath(path));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(71)]
    [InlineData(72)]
    [InlineData(1_000)]
    public void ManagedSha3MatchesThePlatform(int length)
    {
        byte[] data = [.. Enumerable.Range(0, length).Select(i => (byte)i)];
        Assert.Equal(System.Security.Cryptography.SHA3_512.HashData(data), Sha3_512Hasher.Hash(data, managed: true));
    }
}
