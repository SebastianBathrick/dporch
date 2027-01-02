using System.Net.NetworkInformation;
using DPorch.CLI.Commands.Settings;
using DPorch.CLI.Preferences;
using DPorch.Runtime.Networking.Security;
using DPorch.Runtime.Python;
using Spectre.Console;
using Spectre.Console.Cli;

namespace DPorch.CLI.Commands;

/// <summary>
///     Command to manage user preferences.
/// </summary>
sealed class PreferencesCommand : Command<PreferencesCommandSettings>
{
    const int SuccessExitCode = 0;
    const int ErrorExitCode = 1;

    public override int Execute(CommandContext context, PreferencesCommandSettings settings)
    {
        var manager = new PreferencesManager();

        if (!manager.IsPreferencesFile() || settings.NewFile)
        {
            CreatePreferencesFile(manager);
            return SuccessExitCode;
        }

        UserPreferences prefs;

        try
        {
            prefs = manager.GetOrCreatePreferences();
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to load preferences: [yellow]{0}[/]", ex.Message);
            return ErrorExitCode;
        }

        // If no flags provided, display all settings
        if (!HasAnyModificationFlag(settings))
        {
            DisplayAllPreferences(prefs);
            return SuccessExitCode;
        }

        // If the ShowAll flag is set, display all preferences
        if (settings.ShowPath)
        {
            AnsiConsole.Markup($"Preferences file path: [cyan]{manager.PreferencesFilePath}[/]\n");
            return SuccessExitCode;
        }

        // Process each flag sequentially
        if (settings.PythonDllPath != null && !TrySavePythonDll(manager, prefs, settings.PythonDllPath))
            return ErrorExitCode;

        if (settings.DiscoverPort.HasValue && !TrySaveDiscoverPort(manager, prefs, settings.DiscoverPort.Value))
            return ErrorExitCode;

        if (settings.InNetInterface && !TrySaveInputNetInterface(manager, prefs))
            return ErrorExitCode;

        if (settings.OutNetInterfaces && !TrySaveOutputNetInterfaces(manager, prefs))
            return ErrorExitCode;

        if (settings.GenerateSecret && !TrySaveGeneratedGraphSecret(manager, prefs))
            return ErrorExitCode;

        if (settings.EnterSecret && !TrySaveEnteredGraphSecret(manager, prefs))
            return ErrorExitCode;

        return SuccessExitCode;
    }

    public static void CreatePreferencesFile(PreferencesManager? manager = null)
    {
        manager ??= new PreferencesManager();
        var userPrefs = manager.GetOrCreatePreferences();
        manager.SavePreferences(userPrefs);
        AnsiConsole.Markup(
            "[green]Initialized:[/] Created new preferences file at [cyan]{0}[/]\n", manager.PreferencesFilePath);

        AnsiConsole.Markup("\n[yellow]Required preferences have not been assigned values[/]\n");
        AnsiConsole.Markup(
            "[dim]You can assign them now using prompts or later using the pref command with the appropriate options[/]\n\n");

        if (!AnsiConsole.Confirm("Would you like to set required preferences now?"))
            return;

        var pythonDllPrompt = new TextPrompt<string>(
            $"Please enter Python v{PythonDllLocator.MinSupportedVersion} to v{PythonDllLocator.MaxSupportedVersion} " +
            "DLL path:").Validate(s =>
        {
            if (string.IsNullOrWhiteSpace(s))
                return ValidationResult.Error("Python DLL path cannot be empty.");

            if (!s.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                return ValidationResult.Error("File must be a .dll file");

            if (!File.Exists(s))
                return ValidationResult.Error("Python DLL file does not exist");

            return ValidationResult.Success();
        });

        // Offer the located DLL as the answer given by pressing ENTER
        if (PythonDllLocator.Find().DllPath is { } locatedDllPath)
            pythonDllPrompt.DefaultValue(locatedDllPath);

        var pythonDllPath = AnsiConsole.Prompt(pythonDllPrompt);

        if (!TrySavePythonDll(manager, userPrefs, pythonDllPath))
        {
            AnsiConsole.Markup("[red]Failed to save Python DLL path. Preferences file creation incomplete.[/]\n");
            return;
        }

        if (!TrySaveInputNetInterface(manager, userPrefs))
        {
            AnsiConsole.Markup("[red]Failed to save input network interface. Preferences file creation incomplete.[/]\n");
            return;
        }

        if (!TrySaveOutputNetInterfaces(manager, userPrefs))
        {
            AnsiConsole.Markup("[red]Failed to save output network interfaces. Preferences file creation incomplete.[/]\n");
            return;
        }

        var discoveryPort = AnsiConsole.Prompt(new TextPrompt<int>("Please enter service discovery port (1-65535)")
            .DefaultValue(UserPreferences.DefaultDiscoveryPort)
            .Validate(p =>
            {
                if (p < 1 || p > 65535)
                    return ValidationResult.Error("Discovery port must be between 1 and 65535.");

                return ValidationResult.Success();
            }));

        if (!TrySaveDiscoverPort(manager, userPrefs, discoveryPort))
        {
            AnsiConsole.Markup("[red]Failed to save discovery port. Preferences file creation incomplete.[/]\n");
            return;
        }

        AnsiConsole.Markup("[green]Preferences file setup complete![/]\n");

        if (string.IsNullOrWhiteSpace(userPrefs.GraphSecret))
            AnsiConsole.Markup(
                "[dim]Pipelines that connect to other pipelines also need a graph secret. Generate one with[/] " +
                "[cyan]prefs -g[/][dim], or enter one from another machine with[/] [cyan]prefs -s[/]\n");
    }

    static bool TrySavePythonDll(PreferencesManager manager, UserPreferences prefs, string path)
    {
        try
        {
            prefs.PythonDllPath = path;
            manager.SavePreferences(prefs);
            AnsiConsole.MarkupLine("[green]Saved:[/] Python DLL path: [cyan]{0}[/]", path);

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to save Python DLL path: [yellow]{0}[/]", ex.Message);

            return false;
        }
    }

    static bool TrySaveDiscoverPort(PreferencesManager manager, UserPreferences prefs, int port)
    {
        try
        {
            prefs.DiscoveryPort = port;
            manager.SavePreferences(prefs);
            AnsiConsole.MarkupLine("[green]Saved:[/] Discovery port: [cyan]{0}[/]", port);

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to save discovery port: [yellow]{0}[/]", ex.Message);

            return false;
        }
    }

    static bool TrySaveInputNetInterface(PreferencesManager manager, UserPreferences prefs)
    {
        try
        {
            var interfaces = GetNetworkInterfaceNames();

            if (interfaces.Length == 0)
            {
                AnsiConsole.MarkupLine("[red]Error:[/] No network interfaces found.");

                return false;
            }

            var selected = AnsiConsole.Prompt(
                new SelectionPrompt<string>().Title("Select input network interface:") 
                    .AddChoices(interfaces));

            prefs.InputNetInterface = selected;
            manager.SavePreferences(prefs);
            AnsiConsole.MarkupLine("[green]Saved:[/] Input network interface: [cyan]{0}[/]", selected);

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine(
                "[red]Error:[/] Failed to save input network interface: [yellow]{0}[/]", ex.Message);

            return false;
        }
    }

    static bool TrySaveOutputNetInterfaces(PreferencesManager manager, UserPreferences prefs)
    {
        try
        {
            var interfaces = GetNetworkInterfaceNames();

            if (interfaces.Length == 0)
            {
                AnsiConsole.MarkupLine("[red]Error:[/] No network interfaces found.");

                return false;
            }

            var selected = AnsiConsole.Prompt(new MultiSelectionPrompt<string>()
                .Title("Select output network interfaces:").Required().AddChoices(interfaces));

            prefs.OutputNetInterfaces = selected.ToArray();
            manager.SavePreferences(prefs);
            AnsiConsole.MarkupLine("[green]Saved:[/] Output network interfaces: [cyan]{0}[/]",
                string.Join(", ", selected));

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to save output network interfaces: [yellow]{0}[/]",
                ex.Message);

            return false;
        }
    }

    static bool TrySaveGeneratedGraphSecret(PreferencesManager manager, UserPreferences prefs)
    {
        try
        {
            // Replacing a secret cuts this machine off from every pipeline still using the old one
            if (!string.IsNullOrWhiteSpace(prefs.GraphSecret) &&
                !AnsiConsole.Confirm(
                    "A graph secret is already set. Pipelines on machines that keep the current secret will no " +
                    "longer connect to this one. Replace it?", false))
            {
                AnsiConsole.MarkupLine("[cyan]Skipped:[/] [dim]Graph secret unchanged[/]");

                return true;
            }

            var secretText = GraphSecret.ToText(GraphSecret.Generate());

            prefs.GraphSecret = secretText;
            manager.SavePreferences(prefs);

            AnsiConsole.MarkupLine("[green]Saved:[/] Graph secret");
            AnsiConsole.MarkupLine(
                "Enter this value on every other machine in the graph using [cyan]prefs -s[/]. Anyone who has " +
                "it can join the graph, so share it privately:");
            AnsiConsole.WriteLine();
            AnsiConsole.WriteLine(secretText);
            AnsiConsole.WriteLine();

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to save graph secret: [yellow]{0}[/]", ex.Message);

            return false;
        }
    }

    static bool TrySaveEnteredGraphSecret(PreferencesManager manager, UserPreferences prefs)
    {
        try
        {
            // Prompted for and hidden so the secret does not end up on screen or in the shell's history
            var secretText = AnsiConsole.Prompt(new TextPrompt<string>("Paste the graph secret:").Secret().Validate(
                s => GraphSecret.TryParse(s, out _)
                    ? ValidationResult.Success()
                    : ValidationResult.Error(
                        "That is not a graph secret. Generate one with prefs -g on one machine and paste the " +
                        "value it displays.")));

            prefs.GraphSecret = secretText.Trim();
            manager.SavePreferences(prefs);
            AnsiConsole.MarkupLine("[green]Saved:[/] Graph secret");

            return true;
        }
        catch (Exception ex)
        {
            AnsiConsole.MarkupLine("[red]Error:[/] Failed to save graph secret: [yellow]{0}[/]", ex.Message);

            return false;
        }
    }

    static bool HasAnyModificationFlag(PreferencesCommandSettings settings)
    {
        return settings.PythonDllPath != null ||
               settings.DiscoverPort.HasValue ||
               settings.InNetInterface ||
               settings.OutNetInterfaces ||
               settings.GenerateSecret ||
               settings.EnterSecret ||
               settings.ShowPath;
    }

    static void DisplayAllPreferences(UserPreferences prefs)
    {
        AnsiConsole.MarkupLine("");
        AnsiConsole.MarkupLine("[bold underline]Current Preferences:[/]");
        AnsiConsole.MarkupLine("");

        var pythonDllDisplay = !string.IsNullOrWhiteSpace(prefs.PythonDllPath)
            ? prefs.PythonDllPath
            : "[dim](not set)[/]";
        AnsiConsole.MarkupLine($"  [bold]Python DLL Path:[/] {pythonDllDisplay}");
        AnsiConsole.MarkupLine($"  [bold]Discovery Port:[/] {prefs.DiscoveryPort}");

        var inputInterfaceDisplay = !string.IsNullOrWhiteSpace(prefs.InputNetInterface)
            ? prefs.InputNetInterface
            : "[dim](not set)[/]";
        AnsiConsole.MarkupLine($"  [bold]Input Network Interface:[/] {inputInterfaceDisplay}");

        var outputInterfacesDisplay = prefs.OutputNetInterfaces.Length > 0
            ? string.Join(", ", prefs.OutputNetInterfaces)
            : "[dim](not set)[/]";
        AnsiConsole.MarkupLine($"  [bold]Output Network Interfaces:[/] {outputInterfacesDisplay}");

        // The secret itself is never displayed here
        var graphSecretDisplay = !string.IsNullOrWhiteSpace(prefs.GraphSecret) ? "(set)" : "[dim](not set)[/]";
        AnsiConsole.MarkupLine($"  [bold]Graph Secret:[/] {graphSecretDisplay}");
        AnsiConsole.MarkupLine("");
    }

    static string[] GetNetworkInterfaceNames()
    {
        return NetworkInterface.GetAllNetworkInterfaces().Where(ni => ni.OperationalStatus == OperationalStatus.Up)
            .Select(ni => ni.Name).ToArray();
    }
}