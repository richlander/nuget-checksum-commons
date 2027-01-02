using System.Diagnostics;

namespace NuGetChecksumCommons;

internal static class Signatures
{
    public static readonly string[] Names = ["ml-dsa-87", "slh-dsa-shake-256s", "rsa-3072"];
    // Proof-of-concept test keys: the private halves are published so the daily pipeline can sign.
    private static readonly string PrivateDirectory = Path.Combine("keys", "test-private");
    public static string PublicDirectory { get; set; } = Path.Combine("keys", "test");

    public static async Task CreateTestKeys()
    {
        Directory.CreateDirectory(PrivateDirectory);
        Directory.CreateDirectory(PublicDirectory);
        foreach (string name in Names)
        {
            string privateKey = Path.Combine(PrivateDirectory, name + ".pem");
            string publicKey = Path.Combine(PublicDirectory, name + ".pem");
            if (File.Exists(privateKey) || File.Exists(publicKey))
                throw new InvalidOperationException($"Refusing to overwrite an existing test key: {name}");

            if (name == "ml-dsa-87")
                await OpenSsl("genpkey", "-algorithm", "ML-DSA-87", "-out", privateKey);
            else if (name == "slh-dsa-shake-256s")
                await OpenSsl("genpkey", "-algorithm", "SLH-DSA-SHAKE-256s", "-out", privateKey);
            else
                await OpenSsl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", privateKey);
            await OpenSsl("pkey", "-in", privateKey, "-pubout", "-out", publicKey);
        }

        Console.WriteLine($"Generated non-authoritative test keys; private halves in {PrivateDirectory}.");
    }

    public static string PathFor(string rootPath, string name) => $"{rootPath}.sig-{name}";

    public static async Task SignRoot(byte[] rootBytes, string rootPath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(rootPath)!);
        Directory.CreateDirectory(Path.Combine(".private", "work"));
        string nonce = Guid.NewGuid().ToString("N");
        string rootFile = Path.Combine(".private", "work", nonce + ".root");
        await File.WriteAllBytesAsync(rootFile, rootBytes);
        try
        {
            foreach (string name in Names)
            {
                string signature = PathFor(rootPath, name);
                string privateKey = Path.Combine(PrivateDirectory, name + ".pem");
                if (!File.Exists(privateKey))
                    throw new FileNotFoundException($"Missing local test signing key {privateKey}. Run `commons init-test-keys` first.");

                if (name == "rsa-3072")
                    await OpenSsl("dgst", "-sha384", "-sign", privateKey, "-out", signature, rootFile);
                else
                    await OpenSsl("pkeyutl", "-sign", "-inkey", privateKey, "-in", rootFile, "-out", signature);
            }
        }
        finally
        {
            File.Delete(rootFile);
        }
    }

    public static async Task VerifyRoot(byte[] rootBytes, string rootPath)
    {
        Directory.CreateDirectory(Path.Combine(".private", "work"));
        string nonce = Guid.NewGuid().ToString("N");
        string rootFile = Path.Combine(".private", "work", nonce + ".root");
        await File.WriteAllBytesAsync(rootFile, rootBytes);
        try
        {
            foreach (string name in Names)
            {
                string signature = PathFor(rootPath, name);
                string publicKey = Path.Combine(PublicDirectory, name + ".pem");
                if (!File.Exists(publicKey) || !File.Exists(signature))
                    throw new FormatException($"{signature}: missing signature or pinned public test key");

                if (name == "rsa-3072")
                    await OpenSsl("dgst", "-sha384", "-verify", publicKey, "-signature", signature, rootFile);
                else
                    await OpenSsl("pkeyutl", "-verify", "-pubin", "-inkey", publicKey,
                        "-sigfile", signature, "-in", rootFile);
            }
        }
        finally
        {
            File.Delete(rootFile);
        }
    }

    private static async Task OpenSsl(params string[] arguments)
    {
        ProcessStartInfo start = new("openssl")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);

        using Process process = Process.Start(start) ??
            throw new InvalidOperationException("Could not start OpenSSL.");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"openssl {arguments[0]} failed: {(await error).Trim()} {(await output).Trim()}");
    }
}
