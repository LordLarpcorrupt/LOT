using System;
using System.Diagnostics;
using System.IO;

namespace LuaObfuscationTech;

internal static class RubisCli {
    internal static void Publish(string protectedPath, string loaderPath, string version = "4.7") {
        if(version is not ("4.7" or "4.8"))
            throw new ArgumentException("Unsupported Rubis loader version", nameof(version));
        string? script = FindTool();
        if(script is null)
            throw new InvalidOperationException("tools/lot_rubis.py not found. Run from the extracted LOT project directory.");

        string source = Path.GetFullPath(protectedPath);
        string destination = Path.GetFullPath(loaderPath);
        if(!File.Exists(source))
            throw new FileNotFoundException("Protected LOT payload was not written before Rubis upload", source);
        if(string.Equals(source, destination, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new InvalidOperationException("The Rubis loader output must not overwrite the protected payload");

        string? parent = Path.GetDirectoryName(destination);
        if(!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        if(File.Exists(destination)) File.Delete(destination);

        var runners = OperatingSystem.IsWindows()
            ? new[] { "py", "python", "python3" }
            : new[] { "python3", "python" };

        Exception? missing = null;
        foreach(string executable in runners) {
            using var process = new Process();
            process.StartInfo = new ProcessStartInfo {
                FileName = executable,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(script)!
            };
            if(OperatingSystem.IsWindows() && executable == "py") process.StartInfo.ArgumentList.Add("-3");
            process.StartInfo.ArgumentList.Add("-u");
            foreach(string arg in new[] {
                script, "publish", source, "-o", destination,
                "--version", version, "--title", "LOT v" + version + " protected payload"
            }) process.StartInfo.ArgumentList.Add(arg);

            try { process.Start(); }
            catch(System.ComponentModel.Win32Exception ex) { missing = ex; continue; }

            var stdOut = process.StandardOutput.ReadToEndAsync();
            var stdErr = process.StandardError.ReadToEndAsync();
            if(!process.WaitForExit(60000)) {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException("Rubis upload exceeded 60 seconds. The protected output is preserved locally.");
            }

            string stdout = stdOut.GetAwaiter().GetResult().Trim();
            string stderr = stdErr.GetAwaiter().GetResult().Trim();
            if(process.ExitCode != 0) {
                string details = stderr.Length > 0 ? stderr : stdout;
                throw new InvalidOperationException(
                    "Rubis publisher failed via " + executable + " (exit " + process.ExitCode + "): " +
                    (details.Length > 0 ? details : "no output") +
                    ". Script: " + script + ". Protected output is preserved locally.");
            }

            string? marker = null;
            foreach(string rawLine in stdout.Replace("\r", "").Split('\n')) {
                string line = rawLine.Trim();
                if(line.StartsWith("LOT_RUBIS_RESULT\t", StringComparison.Ordinal)) marker = line;
            }
            if(marker is null) {
                throw new InvalidOperationException(
                    "Rubis publisher exited with code 0 but returned no LOT_RUBIS_RESULT marker. " +
                    "Runner: " + executable + ". Script: " + script + ". " +
                    (stdout.Length > 0 ? "stdout: " + stdout : "stdout was empty. ") +
                    (stderr.Length > 0 ? "stderr: " + stderr : "stderr was empty."));
            }

            string[] parts = marker.Split('\t', 3);
            if(parts.Length != 3 || !long.TryParse(parts[2], out long reportedBytes) || reportedBytes <= 0)
                throw new InvalidOperationException("Rubis publisher returned an invalid success marker: " + marker);

            string reportedPath = Path.GetFullPath(parts[1]);
            if(!string.Equals(reportedPath, destination, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                throw new InvalidOperationException("Rubis publisher wrote an unexpected loader path: " + reportedPath);
            if(!File.Exists(destination))
                throw new InvalidOperationException("Rubis publisher reported success but the loader does not exist: " + destination);

            long actualBytes = new FileInfo(destination).Length;
            if(actualBytes <= 0 || actualBytes != reportedBytes)
                throw new InvalidOperationException($"Rubis loader size mismatch: publisher={reportedBytes}, disk={actualBytes}");

            foreach(string rawLine in stdout.Replace("\r", "").Split('\n')) {
                string line = rawLine.Trim();
                if(line.Length > 0 && !line.StartsWith("LOT_RUBIS_RESULT\t", StringComparison.Ordinal))
                    Console.WriteLine(line);
            }
            Console.WriteLine($"[LOT] Rubis loader verified: {destination} ({actualBytes} bytes)");
            return;
        }

        throw new InvalidOperationException(
            "Python 3 is required for the Rubis logo generator (py/python/python3 not found)", missing);
    }

    private static string? FindTool() {
        foreach(string origin in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory }) {
            var dir = new DirectoryInfo(origin);
            for(int i = 0; i < 7 && dir is not null; i++, dir = dir.Parent) {
                string path = Path.Combine(dir.FullName, "tools", "lot_rubis.py");
                if(File.Exists(path)) return Path.GetFullPath(path);
            }
        }
        return null;
    }
}
