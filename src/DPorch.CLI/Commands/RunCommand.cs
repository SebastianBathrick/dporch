using System.Diagnostics;
using System.Text.Json;
using DPorch.CLI.Commands.Settings;
using DPorch.CLI.Preferences;
using DPorch.Logging;
using DPorch.Runtime;
using DPorch.Runtime.Python;
using Microsoft.Extensions.DependencyInjection;
using Spectre.Console;
using Spectre.Console.Cli;

namespace DPorch.CLI.Commands;

/// <summary>
///     Command to execute one or more pipeline configurations.
/// </summary>
public sealed class RunCommand : Command<RunCommandSettings>
{
    #region Constants & Static Readonlys

    const int ErrorExitCode = 1;
    const int SuccessExitCode = 0;
    const int ExitTimeoutSeconds = 10;
    const string RunCommandName = "run";
    const string LogLevelFlag = "--log-level";
    const string FallbackMainModuleFileName = "dporch";

    #endregion

    #region Execution

    public override int Execute(CommandContext context, RunCommandSettings settings)
    {
        if (settings.ConfigFilePaths.Length > 1 && !StartAdditionalPipelineProcesses(settings))
            return ErrorExitCode;

        return ExecuteAsync(settings).GetAwaiter().GetResult();
    }

    async Task<int> ExecuteAsync(RunCommandSettings settings)
    {
        var pipe = await BuildPipelineFromConfig(settings.ConfigFilePaths[0], settings);

        if (pipe == null)
        {
            AnsiConsole.MarkupLine("[dim]Aborting...[/]");
            return ErrorExitCode;
        }

        using var cts = new CancellationTokenSource();
        SetupCancellationHandler(cts);

        var exitTcs = new TaskCompletionSource();

        if (!await StartPipeline(pipe, cts.Token, exitTcs))
            return ErrorExitCode;

        return await WaitForPipelineCompletion(exitTcs, cts.Token);
    }

    static async Task<bool> StartPipeline(IPipeline pipe, CancellationToken cancelTkn, TaskCompletionSource exitTcs)
    {
        if (await pipe.TryStart(exitTcs, cancelTkn))
            return true;

        AnsiConsole.MarkupLine("[red]Error:[/] Failed to start pipeline");
        return false;
    }

    static async Task<int> WaitForPipelineCompletion(TaskCompletionSource pipeExitTcs, CancellationToken cancelTkn)
    {
        try
        {
            await pipeExitTcs.Task;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Pipeline terminated due to an error: {0}", ex.Message);
            return ErrorExitCode;
        }

        if (pipeExitTcs.Task.IsFaulted)
        {
            var exception = pipeExitTcs.Task.Exception?.Flatten();
            AnsiConsole.MarkupLine("[red]Error:[/] Pipeline faulted: {0}", exception?.Message ?? "Unknown error");
            return ErrorExitCode;
        }

        if (!pipeExitTcs.Task.IsCompleted)
        {
            var timeoutTask = Task.Delay(TimeSpan.FromSeconds(ExitTimeoutSeconds), cancelTkn);
            var completedTask = await Task.WhenAny(pipeExitTcs.Task, timeoutTask);

            if (completedTask == timeoutTask)
            {
                AnsiConsole.MarkupLine(
                    "[red]Error:[/] Pipeline did not terminate within [cyan]{0}[/] seconds. Forcing exit.", ExitTimeoutSeconds);
                return ErrorExitCode;
            }
        }

        AnsiConsole.MarkupLine("[green] Pipeline completed successfully [/]");
        return SuccessExitCode;
    }

    static void SetupCancellationHandler(CancellationTokenSource? cts)
    {
        Console.CancelKeyPress += (_, eventArgs) =>
        {
            AnsiConsole.MarkupLine("[yellow]Cancellation requested...[/]");
            cts?.Cancel();
            eventArgs.Cancel = true;
        };
    }

    #endregion

    #region Pipeline Building

    static async Task<IPipeline?> BuildPipelineFromConfig(string configPath, RunCommandSettings settings)
    {
        var prefs = LoadUserPreferences();

        if (prefs == null)
            return null;

        var config = await LoadPipelineConfig(configPath);

        if (config == null)
            return null;

        if (settings.IsLogLevelAssignment())
            ILogger.DefaultMinimumLogLevel = settings.MinimumLogLevelEnum;

        // A pipeline that talks to other pipelines only runs unprotected if the user explicitly asked for it
        if (!RunSecurity.TryResolveGraphSecret(config, prefs, settings.Insecure, out var graphSecret,
                out var securityError))
        {
            AnsiConsole.MarkupLine("[red]Error:[/] {0}", Markup.Escape(securityError));
            return null;
        }

        if (!TryResolvePythonDll(prefs))
            return null;

        var configDir = Path.GetDirectoryName(Path.GetFullPath(configPath)) ?? Directory.GetCurrentDirectory();

        return await BuildPipeline(config, prefs, configDir, graphSecret);
    }

    static UserPreferences? LoadUserPreferences()
    {
        var prefsMng = new PreferencesManager();

        if (prefsMng.IsPreferencesFile())
            return prefsMng.LoadPreferences();

        AnsiConsole.MarkupLine(
            "[red]Error:[/] Preferences file not found. Run the [cyan]prefs[/] command to create preferences.");
        return null;

    }

    /// <summary>
    ///     Ensures the preferences hold a usable Python DLL path, searching for one if none is set.
    /// </summary>
    /// <remarks>
    ///     A located path is not saved, so a later run still finds Python after it was updated or moved. A path the
    ///     user set is never replaced, because scripts may depend on the packages of that installation.
    /// </remarks>
    static bool TryResolvePythonDll(UserPreferences prefs)
    {
        var isPathSet = !string.IsNullOrWhiteSpace(prefs.PythonDllPath);
        var status = isPathSet ? PythonDllLocator.GetStatus(prefs.PythonDllPath) : PythonDllStatus.Missing;

        if (status == PythonDllStatus.Usable)
            return true;

        var located = PythonDllLocator.Find();

        if (!isPathSet && located.DllPath != null)
        {
            prefs.PythonDllPath = located.DllPath;
            AnsiConsole.MarkupLine("[blue]Info:[/] No Python DLL path is set. Using [cyan]{0}[/]",
                Markup.Escape(located.DllPath));

            return true;
        }

        var problem = status switch
        {
            _ when !isPathSet => "No Python DLL path is set",
            PythonDllStatus.Missing => "The Python DLL path that is set does not exist",
            PythonDllStatus.UnsupportedVersion => "The Python DLL path that is set is for an unsupported version",
            _ => "The Python DLL path that is set is not a DLL for this processor architecture"
        };

        AnsiConsole.MarkupLine("[red]Error:[/] {0}. DPorch needs Python {1} to {2}.", problem,
            PythonDllLocator.MinSupportedVersion, PythonDllLocator.MaxSupportedVersion);

        if (isPathSet)
            AnsiConsole.MarkupLine("Path that is set: [yellow]{0}[/]", Markup.Escape(prefs.PythonDllPath));

        if (located.DllPath != null)
        {
            AnsiConsole.MarkupLine("A usable Python was found. To use it, run:");

            // Written without markup or wrapping so the command can be copied
            Console.WriteLine($"  dporch prefs -p \"{located.DllPath}\"");

            return false;
        }

        AnsiConsole.MarkupLine(
            "No usable Python was found on this computer. Install one, or set its path with [cyan]prefs -p[/].");

        foreach (var dllPath in located.UnusableDllPaths)
            AnsiConsole.MarkupLine("[dim]Found, but not usable: {0}[/]", Markup.Escape(dllPath));

        return false;
    }

    static async Task<PipelineConfig?> LoadPipelineConfig(string configPath)
    {
        try
        {
            var configJson = await File.ReadAllTextAsync(configPath);
            var config = JsonSerializer.Deserialize<PipelineConfig>(configJson, new JsonSerializerOptions
                { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });

            if (config == null)
                AnsiConsole.MarkupLine("[red]Error:[/] Pipeline configuration deserialized to null.");

            return config;
        }
        catch (JsonException ex)
        {
            AnsiConsole.MarkupLine(
                "[red]Error:[/] Pipeline configuration is malformed: [yellow]{0}[/]", ex.Message);
            return null;
        }
        catch (IOException ex)
        {
            AnsiConsole.MarkupLine(
                "[red]Error:[/] Failed to read pipeline configuration file: [yellow]{0}[/]", ex.Message);
            return null;
        }
    }
    
    static async Task<IPipeline> BuildPipeline(PipelineConfig config,
        UserPreferences prefs,
        string configDir,
        byte[]? graphSecret)
    {
        var sp = RuntimeServices.GetServiceProvider(graphSecret);
        
        // TODO: Handle this dependency better - consider dependency injection
        PythonGil.Initialize(prefs.PythonDllPath, configDir, sp.GetRequiredService<ILogger>());
        
        var builder = sp.GetRequiredService<IPipelineBuilder>();

        ConfigureInputStep(builder, config, prefs);
        await ConfigureScriptSteps(builder, config, configDir);
        ConfigureOutputStep(builder, config, prefs);

        return builder.SetName(config.Name).Build();
    }

    static void ConfigureInputStep(IPipelineBuilder builder, PipelineConfig config, UserPreferences prefs)
    {
        if (config.SourcePipelineCount == 0)
            return;

        builder
            .SetInputStep(
                config.Name,
                config.SourcePipelineCount,
                prefs.DiscoveryPort,
                prefs.InputNetInterface,
                prefs.OutputNetInterfaces)
            .SetDeserializeStep();
    }

    static async Task ConfigureScriptSteps(IPipelineBuilder builder, PipelineConfig config, string configDir)
    {
        foreach (var scrRelPath in config.Scripts)
        {
            var scrAbsPath = Path.Combine(configDir, scrRelPath);

            if (!File.Exists(scrAbsPath))
                throw new FileNotFoundException($"Script file not found: {scrAbsPath}");

            if (!Path.GetExtension(scrAbsPath).Equals(".py", StringComparison.OrdinalIgnoreCase))
                throw new Exception($"Script file must be a Python file: {scrAbsPath}");

            var scrName = Path.GetFileName(scrAbsPath);
            var code = await File.ReadAllTextAsync(scrAbsPath);

            builder.AddScriptStep(scrName, code);
        }
    }

    static void ConfigureOutputStep(IPipelineBuilder builder, PipelineConfig config, UserPreferences prefs)
    {
        if (config.TargetPipelineNames.Length == 0)
            return;

        builder
            .SetSerializeStep()
            .SetOutputStep(config.Name, config.TargetPipelineNames, prefs.DiscoveryPort, prefs.OutputNetInterfaces);
    }

    #endregion

    #region Multi-Process Management

    bool StartAdditionalPipelineProcesses(RunCommandSettings settings)
    {
        AnsiConsole.MarkupLine("[blue]Info:[/] Starting additional pipeline processes...");

        var startedProcs = new List<Process>();

        try
        {
            // Skip the first config - it will be executed by the current process
            foreach (var configPath in settings.ConfigFilePaths.Skip(1))
            {
                var process = LaunchPipelineProcess(configPath, settings);
                startedProcs.Add(process);
            }

            AnsiConsole.MarkupLine(
                "[green]Started[/] [cyan]{0}[/] additional pipeline process(es)", startedProcs.Count);

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine(
                "[red]Error:[/] Failed to start pipeline process: [yellow]{0}[/]",
                ex.Message);

            // Clean up any processes that were successfully started
            TerminateProcesses(startedProcs);

            return false;
        }
    }

    static Process LaunchPipelineProcess(string configPath, RunCommandSettings settings)
    {
        var exePath = Process.GetCurrentProcess().MainModule?.FileName ?? FallbackMainModuleFileName;
        var args = BuildProcessArguments(GetChildProcessArguments(configPath, settings));

        var proc = Process.Start(exePath, args);

        if (proc == null)
            throw new InvalidOperationException($"Failed to start process for configuration: {configPath}");

        return proc;
    }

    /// <summary>
    ///     Builds the arguments for a process that runs one more pipeline with the same options as this one.
    /// </summary>
    /// <remarks>
    ///     Every option that changes how a pipeline runs must be passed on. Otherwise the pipelines started from
    ///     one command would behave differently from each other, e.g. only the first would honor --insecure.
    /// </remarks>
    internal static string[] GetChildProcessArguments(string configPath, RunCommandSettings settings)
    {
        var arguments = new List<string> { RunCommandName, configPath };

        if (settings.Insecure)
            arguments.Add(CommandsInfo.RunInsecureOption);

        if (!string.IsNullOrWhiteSpace(settings.MinimumLogLevel))
        {
            arguments.Add(LogLevelFlag);
            arguments.Add(settings.MinimumLogLevel);
        }

        return arguments.ToArray();
    }

    static string BuildProcessArguments(params string[] arguments)
    {
        // Quote arguments containing whitespace
        var quotedArguments = arguments.Select(arg =>
            arg.Contains(' ') ? $"\"{arg}\"" : arg);

        return string.Join(' ', quotedArguments);
    }

    static void TerminateProcesses(IEnumerable<Process> procs)
    {
        foreach (var process in procs)
            try
            {
                if (!process.HasExited) process.Kill();
            }
            catch (Exception ex)
            {
                AnsiConsole.MarkupLine("[yellow]Warning:[/] Failed to terminate process [cyan]{0}[/]: [dim]{1}[/]",
                    process.Id, ex.Message);
            }
    }

    #endregion
}