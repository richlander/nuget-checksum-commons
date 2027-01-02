using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace NuGetChecksumCommons;

// The detached files.sum of a package archive, by the nuget-checksum/v1 rules in the
// NuGet Package Integrity Proposal and richlander/checksum-exploration: one size,
// sha3-512 and sha512 line per file entry, named exactly as in the archive, in byte order.
internal static class FilesSum
{
    public const string Header = "# nuget-checksum/v1";

    // Entry names without the UTF-8 flag must be ASCII; how to read anything else is an open question upstream.
    private static readonly Encoding UnflaggedNames =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    public static byte[] Generate(string archivePath, PackageIdentity identity)
    {
        using FileStream stream = File.OpenRead(archivePath);
        return Generate(stream, identity);
    }

    public static byte[] Generate(Stream stream, PackageIdentity identity)
    {
        ZipArchive archive;
        try
        {
            archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true, UnflaggedNames);
        }
        catch (DecoderFallbackException error)
        {
            throw new FormatException($"{identity.Id} {identity.Version}: an entry name without the UTF-8 flag is not ASCII", error);
        }

        using (archive)
        {
            List<(byte[] Path, string Lines)> files = [];
            Dictionary<string, string> exact = new(StringComparer.Ordinal);
            HashSet<string> folded = new(StringComparer.Ordinal);
            byte[] buffer = new byte[128 * 1024];
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string path = entry.FullName;
                if (path.EndsWith('/') || path == "files.sum")
                    continue;
                if (path.Length == 0 || path.StartsWith('/') || path.Split('/').Contains("..") ||
                    path.IndexOfAny(['\r', '\n', '\0']) >= 0)
                    throw new FormatException($"{identity.Id} {identity.Version}: unexpected entry name {path}");
                using IncrementalHash sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
                using Sha3_512Hasher sha3 = new();
                long size = 0;
                using (Stream content = entry.Open())
                {
                    int read;
                    while ((read = content.Read(buffer)) > 0)
                    {
                        sha512.AppendData(buffer, 0, read);
                        sha3.Append(buffer.AsSpan(0, read));
                        size += read;
                    }
                }

                string target = $"{identity.Id} {identity.Version}/{path}";
                string lines = $"{target} size:{size}\n" +
                    $"{target} sha3-512:{Convert.ToHexStringLower(sha3.Finish())}\n" +
                    $"{target} sha512:{Convert.ToHexStringLower(sha512.GetHashAndReset())}\n";
                // A name listed more than once with identical bytes is one file and is listed once.
                if (exact.TryGetValue(path, out string? earlier))
                {
                    if (earlier != lines)
                        throw new FormatException($"{identity.Id} {identity.Version}: entry {path} is listed twice with different bytes");
                    continue;
                }
                if (!folded.Add(AsciiLower(path)))
                    throw new FormatException($"{identity.Id} {identity.Version}: entry {path} differs from another only by ASCII case");
                exact.Add(path, lines);
                files.Add((Encoding.UTF8.GetBytes(path), lines));
            }

            files.Sort((a, b) => a.Path.AsSpan().SequenceCompareTo(b.Path));
            StringBuilder text = new(Header + "\n");
            foreach ((_, string lines) in files)
                text.Append(lines);
            return new UTF8Encoding(false).GetBytes(text.ToString());
        }
    }

    private static string AsciiLower(string value) =>
        string.Create(value.Length, value, (span, source) =>
        {
            for (int i = 0; i < source.Length; i++)
                span[i] = source[i] is >= 'A' and <= 'Z' ? (char)(source[i] + 32) : source[i];
        });
}
