namespace NuGetChecksumCommons;

// The substitution test. For each package version in a nuget-checksum/v1 packages.sum that the
// commons also has, take the commons lines, replace the package key with the lower-case ID and
// version, and require the size, sha512 and files.sum sha512 lines to equal the packages.sum lines
// as strings.
internal static class CompareSum
{
    public static int Run(string sumFile)
    {
        string[] lines = File.ReadAllLines(sumFile);
        if (lines.Length == 0 || lines[0] != FilesSum.Header)
            throw new FormatException($"{sumFile}: first line must be \"{FilesSum.Header}\"");

        // packages.sum target is "<id> <version>" or "<id> <version>/files.sum".
        Dictionary<(string Id, string Version), List<string>> expected = [];
        foreach (string line in lines.Skip(1))
        {
            string[] fields = line.Split(' ');
            if (fields.Length != 3)
                throw new FormatException($"{sumFile}: unexpected line {line}");
            string version = fields[1].Split('/')[0];
            (string, string) key = (fields[0], version);
            if (!expected.TryGetValue(key, out List<string>? list))
                expected.Add(key, list = []);
            list.Add(line);
        }

        // Package lines by target key: "sha512:<package key>".
        Dictionary<string, List<string>> commons = new(StringComparer.Ordinal);
        foreach (string path in Directory.EnumerateDirectories(".").Select(Path.GetFileName)
            .Where(d => d is { Length: 4 } && d.All(char.IsAsciiDigit))
            .SelectMany(d => Directory.EnumerateFiles(d!, "*.txt")))
        {
            foreach (string line in File.ReadLines(path).Skip(1).Where(l => l.StartsWith("sha512:", StringComparison.Ordinal)))
            {
                string key = line[..(7 + 128)];
                if (!commons.TryGetValue(key, out List<string>? list))
                    commons.Add(key, list = []);
                list.Add(line);
            }
        }

        int compared = 0, absent = 0, differing = 0;
        foreach (((string id, string version), List<string> sumLines) in expected.OrderBy(p => p.Key.Id, StringComparer.Ordinal))
        {
            string hashed = $"sha512:{Format.PackageKey(PackageIdentity.ParseNormalized(id, version))}";
            if (!commons.TryGetValue(hashed, out List<string>? found))
            {
                Console.WriteLine($"not in the commons: {id} {version}");
                absent++;
                continue;
            }

            string[] substituted = [.. found.Select(line => $"{id} {version}" + line[hashed.Length..])];
            bool equal = true;
            foreach (string sumLine in sumLines)
            {
                if (!substituted.Contains(sumLine, StringComparer.Ordinal))
                {
                    Console.WriteLine($"DIFFERS {id} {version}: {sumLine}");
                    equal = false;
                }
            }
            string[] keys = [.. sumLines.Select(l => string.Join(' ', l.Split(' ')[1..2]) + " " + l.Split(' ')[2].Split(':')[0])];
            if (!keys.Order(StringComparer.Ordinal).SequenceEqual(
                    new[] { $"{version} size", $"{version} sha512", $"{version}/files.sum sha512" }.Order(StringComparer.Ordinal)))
            {
                Console.WriteLine($"DIFFERS {id} {version}: packages.sum does not have exactly the size, sha512 and files.sum sha512 lines");
                equal = false;
            }
            Console.WriteLine($"{(equal ? "equal" : "DIFFERENT")}: {id} {version} ({sumLines.Count} lines)");
            compared++;
            if (!equal)
                differing++;
        }

        Console.WriteLine($"Compared {compared} package versions: {compared - differing} equal, {differing} different; {absent} not in the commons.");
        return differing == 0 ? 0 : 2;
    }
}
