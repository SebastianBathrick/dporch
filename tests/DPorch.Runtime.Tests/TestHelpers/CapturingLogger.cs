using DPorch.Logging;

namespace DPorch.Runtime.Tests.TestHelpers;

/// <summary>
///     Logger implementation that keeps every entry in memory so tests can assert on what was logged.
/// </summary>
public class CapturingLogger : ILogger
{
    private readonly List<(LogLevel Level, string Message, object?[] Props)> _entries = [];
    private readonly object _lock = new();

    public LogLevel MinimumLogLevel { get; set; } = LogLevel.Trace;

    /// <summary>
    ///     Gets the message templates logged at the given level, in the order they were written.
    /// </summary>
    public IReadOnlyList<string> GetMessages(LogLevel lvl)
    {
        lock (_lock)
            return _entries.Where(e => e.Level == lvl).Select(e => e.Message).ToList();
    }

    /// <summary>
    ///     Gets the values that were logged with the given message template at the given level, one array per
    ///     entry, in the order they were written.
    /// </summary>
    public IReadOnlyList<object?[]> GetProperties(LogLevel lvl, string msg)
    {
        lock (_lock)
            return _entries.Where(e => e.Level == lvl && e.Message == msg).Select(e => e.Props).ToList();
    }

    public void Write(LogLevel lvl, string msg, params object?[]? props)
    {
        lock (_lock)
            _entries.Add((lvl, msg, props ?? []));
    }

    public void Write(LogLevel lvl, string msg, Exception ex, params object?[]? props)
    {
        Write(lvl, msg, props);
    }

    public void Info(string msg, params object?[]? props)
    {
        Write(LogLevel.Info, msg, props);
    }

    public void Warn(string msg, params object?[]? props)
    {
        Write(LogLevel.Warning, msg, props);
    }

    public void Error(string msg, params object?[]? props)
    {
        Write(LogLevel.Error, msg, props);
    }

    public void Error(Exception ex, string msg, params object?[]? props)
    {
        Write(LogLevel.Error, msg, props);
    }

    public void Fatal(string msg, params object?[]? props)
    {
        Write(LogLevel.Fatal, msg, props);
    }

    public void Fatal(Exception ex, string msg, params object?[]? props)
    {
        Write(LogLevel.Fatal, msg, props);
    }

    public void Debug(string msg, params object?[]? props)
    {
        Write(LogLevel.Debug, msg, props);
    }

    public void Trace(string msg, params object?[]? props)
    {
        Write(LogLevel.Trace, msg, props);
    }
}
