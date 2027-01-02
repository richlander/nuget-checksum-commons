using System.Security.Cryptography;
using System.Text;

namespace NuGetChecksumCommons;

internal static class Hashing
{
    public static DualHash Compute(ReadOnlySpan<byte> bytes) => new(
        Convert.ToHexStringLower(SHA512.HashData(bytes)),
        Convert.ToHexStringLower(Sha3_512Hasher.Hash(bytes)));

    public static string PackageName(string id) =>
        Convert.ToHexStringLower(SHA512.HashData(Encoding.UTF8.GetBytes(id)));

    public static string Date(DateOnly date) => date.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    public static byte[] Utf8Lines(IEnumerable<string> lines) =>
        new UTF8Encoding(false).GetBytes(string.Concat(lines.Select(line => line + "\n")));

    public static string[] ReadLines(byte[] bytes, string location, bool allowHeaderOnly = false)
    {
        if (bytes.Length == 0 || bytes[^1] != '\n' ||
            bytes.Any(b => b is (< 32 and not 10) or 13 or 127))
        {
            throw new FormatException($"{location}: expected non-empty UTF-8 text with LF endings and no control characters");
        }

        try
        {
            string text = new UTF8Encoding(false, true).GetString(bytes.AsSpan(0, bytes.Length - 1));
            string[] lines = text.Split('\n');
            if (!allowHeaderOnly && lines.Any(string.IsNullOrEmpty))
                throw new FormatException($"{location}: blank lines are not allowed");
            return lines;
        }
        catch (DecoderFallbackException error)
        {
            throw new FormatException($"{location}: invalid UTF-8", error);
        }
    }

    public static bool IsDigest(string value) => CommonsData.IsHexDigest(value);
}
