using DPorch.CLI.Preferences;
using DPorch.Runtime.Networking.Security;

namespace DPorch.CLI;

/// <summary>
///     Decides how a pipeline's connections to other pipelines are protected when it is run.
/// </summary>
static class RunSecurity
{
    const string NoGraphSecretError =
        "This pipeline connects to other pipelines, but no graph secret is set. Run 'dporch prefs -g' to generate " +
        "one, then 'dporch prefs -s' on each other machine to enter it. To run without authentication and " +
        "encryption instead, add --insecure.";

    const string InvalidGraphSecretError =
        "The graph secret in the preferences file is not valid. Run 'dporch prefs -g' to generate a new one, or " +
        "'dporch prefs -s' to enter it again.";

    /// <summary>
    ///     Determines whether a pipeline has sources or targets, and therefore talks to other pipelines.
    /// </summary>
    public static bool IsNetworked(PipelineConfig config)
    {
        return config.SourcePipelineCount > 0 || config.TargetPipelineNames is { Length: > 0 };
    }

    /// <summary>
    ///     Resolves the graph secret a pipeline must run with.
    /// </summary>
    /// <param name="config"> The pipeline about to run. </param>
    /// <param name="prefs"> The user's preferences, which hold the graph secret if one is set. </param>
    /// <param name="isInsecure"> Whether the user explicitly asked to run without a graph secret. </param>
    /// <param name="graphSecret">
    ///     The secret to run with, or <c> null </c> if the pipeline runs unprotected or never talks to another
    ///     pipeline.
    /// </param>
    /// <param name="errorMsg"> Why the pipeline must not run, when the result is <c> false </c>. </param>
    /// <returns>
    ///     <c> false </c> if the pipeline connects to other pipelines but has neither a usable graph secret nor
    ///     the user's explicit choice to go without one; otherwise, <c> true </c>.
    /// </returns>
    public static bool TryResolveGraphSecret(PipelineConfig config,
        UserPreferences prefs,
        bool isInsecure,
        out byte[]? graphSecret,
        out string errorMsg)
    {
        graphSecret = null;
        errorMsg = string.Empty;

        // Nothing to protect, and an explicit opt-out always wins over a stored secret
        if (!IsNetworked(config) || isInsecure)
            return true;

        if (string.IsNullOrWhiteSpace(prefs.GraphSecret))
        {
            errorMsg = NoGraphSecretError;

            return false;
        }

        if (!GraphSecret.TryParse(prefs.GraphSecret, out var parsedSecret))
        {
            errorMsg = InvalidGraphSecretError;

            return false;
        }

        graphSecret = parsedSecret;

        return true;
    }
}
