using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;

namespace NuGetChecksumCommons;

// SHA3-512 from the platform when available (Linux, Windows); a managed implementation otherwise (macOS).
internal sealed class Sha3_512Hasher(bool managed = false) : IDisposable
{
    private readonly IncrementalHash? platform = !managed && SHA3_512.IsSupported
        ? IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512) : null;
    private readonly Sha3Digest fallback = new(512);

    public void Append(ReadOnlySpan<byte> data)
    {
        if (platform is not null)
            platform.AppendData(data);
        else
            fallback.BlockUpdate(data);
    }

    public byte[] Finish()
    {
        if (platform is not null)
            return platform.GetHashAndReset();
        byte[] hash = new byte[64];
        fallback.DoFinal(hash);
        return hash;
    }

    public static byte[] Hash(ReadOnlySpan<byte> data, bool managed = false)
    {
        using Sha3_512Hasher hasher = new(managed);
        hasher.Append(data);
        return hasher.Finish();
    }

    public void Dispose() => platform?.Dispose();
}
