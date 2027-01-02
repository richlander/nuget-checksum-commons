using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NuGetChecksumCommons;

internal static class History
{
    private static readonly Regex DayFile = new(@"^[0-9]{4}/[0-9]{4}-[0-9]{2}-[0-9]{2}\.txt$", RegexOptions.CultureInvariant);
    private static readonly Regex RootFile = new(@"^roots/[0-9]{4}/[0-9]{4}-[0-9]{2}-[0-9]{2}\.txt$", RegexOptions.CultureInvariant);

    // The first data commit adds genesis.txt, consecutive day files from the first day through the first
    // root's day, and that root. Each later data commit adds the next day's file and root. Day files,
    // genesis.txt and archived roots never change after they are added; root.txt is replaced by a copy of
    // the new root, and the signature report is only appended to.
    public static async Task<int> Verify()
    {
        string format = await GitText("rev-parse", "--show-object-format");
        if (format != "sha256")
            throw new FormatException($"Repository uses Git {format}, expected sha256.");

        string[] commits = (await GitText("rev-list", "--reverse", "--topo-order", "HEAD"))
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int dataCommits = 0;
        DateOnly? previousDay = null;
        foreach (string commit in commits)
        {
            string[] changes = (await GitText("diff-tree", "--root", "--no-commit-id", "--no-renames",
                    "--name-status", "-r", "-z", commit, "--"))
                .Split('\0', StringSplitOptions.RemoveEmptyEntries);
            List<(string Status, string Path)> parsed = [];
            for (int i = 0; i < changes.Length; i += 2)
                parsed.Add((changes[i], changes[i + 1]));
            if (!parsed.Any(change => Manifest.IsGeneratedDataPath(change.Path)))
                continue;

            dataCommits++;
            bool first = previousDay is null;
            var dayFiles = parsed.Where(change => DayFile.IsMatch(change.Path)).ToArray();
            var rootFiles = parsed.Where(change => RootFile.IsMatch(change.Path)).ToArray();
            if (rootFiles.Length != 1 || dayFiles.Length == 0)
                throw new FormatException($"{commit}: expected new day files and one root");

            string rootPath = rootFiles[0].Path;
            DateOnly rootDay = DateOnly.ParseExact(Path.GetFileNameWithoutExtension(rootPath), "yyyy-MM-dd", CultureInfo.InvariantCulture);
            DateOnly[] days = [.. dayFiles.Select(change => DateOnly.ParseExact(Path.GetFileNameWithoutExtension(change.Path),
                "yyyy-MM-dd", CultureInfo.InvariantCulture)).Order()];
            if (days[^1] != rootDay || days.Length != rootDay.DayNumber - days[0].DayNumber + 1 ||
                (!first && (days.Length != 1 || rootDay != previousDay!.Value.AddDays(1))))
                throw new FormatException(first
                    ? $"{commit}: the first data commit must add consecutive day files ending at its root"
                    : $"{commit}: a daily data commit must add exactly the day after {previousDay}");
            previousDay = rootDay;

            HashSet<string> expected =
            [
                .. dayFiles.Select(change => change.Path),
                rootPath, .. Signatures.Names.Select(name => Signatures.PathFor(rootPath, name)),
                Manifest.LatestRoot, .. Signatures.Names.Select(name => Signatures.PathFor(Manifest.LatestRoot, name))
            ];
            if (first)
                expected.Add(Manifest.GenesisPath);
            if (parsed.Any(change => change.Path == Manifest.SignatureReportPath))
                expected.Add(Manifest.SignatureReportPath);
            if (!parsed.Where(change => Manifest.IsGeneratedDataPath(change.Path)).Select(change => change.Path)
                    .ToHashSet(StringComparer.Ordinal).SetEquals(expected))
                throw new FormatException($"{commit}: data commit has unexpected or missing files");
            bool Replaceable(string path) => path == Manifest.SignatureReportPath ||
                path == Manifest.LatestRoot || path.StartsWith(Manifest.LatestRoot + ".sig-", StringComparison.Ordinal);
            if (parsed.Where(change => expected.Contains(change.Path)).Any(change =>
                    change.Status is not ("A" or "M") || (change.Status == "M" && (first || !Replaceable(change.Path)))))
                throw new FormatException($"{commit}: a data file other than root.txt or the signature report was changed or removed");

            string[] parents = (await GitText("show", "-s", "--format=%P", commit))
                .Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parents.Length > 1)
                throw new FormatException($"{commit}: merge commits are not permitted in the append-only publication history");
            if (!first && parsed.Any(change => change.Path == Manifest.SignatureReportPath && change.Status == "M"))
            {
                byte[] before = await GitBytes(parents[0], Manifest.SignatureReportPath);
                byte[] after = await GitBytes(commit, Manifest.SignatureReportPath);
                if (!after.AsSpan().StartsWith(before))
                    throw new FormatException($"{commit}: the signature report was not append-only");
            }

            byte[] archivedRoot = await GitBytes(commit, rootPath);
            byte[] latestRoot = await GitBytes(commit, Manifest.LatestRoot);
            if (!archivedRoot.AsSpan().SequenceEqual(latestRoot))
                throw new FormatException($"{commit}: {Manifest.LatestRoot} is not a copy of the archived day's root");
            foreach (string algorithm in Signatures.Names)
            {
                byte[] archivedSig = await GitBytes(commit, Signatures.PathFor(rootPath, algorithm));
                byte[] latestSig = await GitBytes(commit, Signatures.PathFor(Manifest.LatestRoot, algorithm));
                if (!archivedSig.AsSpan().SequenceEqual(latestSig))
                    throw new FormatException($"{commit}: root signature copy differs for {algorithm}");
            }
        }

        return dataCommits;
    }

    private static async Task<string> GitText(params string[] args)
    {
        byte[] bytes = await GitBytes(args);
        return Encoding.UTF8.GetString(bytes).Trim();
    }

    private static async Task<byte[]> GitBytes(string commit, string path, bool allowMissing = false) =>
        await GitBytes(["show", $"{commit}:{path}"], allowMissing);

    private static async Task<byte[]> GitBytes(string[] args, bool allowMissing = false)
    {
        ProcessStartInfo start = new("git") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string arg in args)
            start.ArgumentList.Add(arg);
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("Could not start git");
        using MemoryStream output = new();
        Task copy = process.StandardOutput.BaseStream.CopyToAsync(output);
        Task<string> error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        await copy;
        if (process.ExitCode != 0)
        {
            if (allowMissing)
                return [];
            throw new InvalidOperationException($"git {args[0]} failed: {(await error).Trim()}");
        }

        return output.ToArray();
    }
}
