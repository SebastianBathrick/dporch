using DPorch.Classes;
using DPorch.Classes.Logging;
using DPorch.Logging;
using DPorch.Runtime.Python.ManagedVariables;
using DPorch.Runtime.Steps;
using Microsoft.Extensions.DependencyInjection;

namespace DPorch.Runtime;

public class RuntimeServices
{
    /// <summary>
    ///     Builds the service provider that creates loggers and pipeline builders wired to the runtime's steps.
    /// </summary>
    /// <param name="graphSecret">
    ///     The secret shared by every pipeline in the graph (see
    ///     <see cref="Networking.Security.GraphSecret" />). When provided, pipelines only connect to pipelines that
    ///     hold the same secret and encrypt every message they exchange. When <c> null </c>, pipelines connect to
    ///     any pipeline that also runs without a secret and exchange messages unprotected.
    /// </param>
    public static IServiceProvider GetServiceProvider(byte[]? graphSecret = null)
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddTransient<ILogger, ConsoleLogger>(sp =>
        {
            var log = new ConsoleLogger();
            log.MinimumLogLevel = ILogger.DefaultMinimumLogLevel;

            return log;
        });
        serviceCollection.AddTransient<IPipelineBuilder, PipelineBuilder>(sp =>
        {
            var builder = new PipelineBuilder(new Pipeline(),
                (pipeName, srcPipesCount, discoverPort, inNetIface, outNetIfaces) => new TcpInputStep(pipeName,
                    srcPipesCount, discoverPort, inNetIface, outNetIfaces, sp.GetRequiredService<ILogger>(),
                    graphSecret),
                () => new PickleSerializeStep(),
                (name, code) => new PythonScriptStep(name, code, [new DeltaTimePythonVariable()],
                    sp.GetRequiredService<ILogger>()),
                () => new PickleDeserializeStep(),
                (pipeName, outTargPipes, discoveryPort) => new TcpOutputStep(pipeName, outTargPipes,
                    discoveryPort, sp.GetRequiredService<ILogger>(), graphSecret));

            builder.SetLogger(sp.GetRequiredService<ILogger>());

            return builder;
        });

        return serviceCollection.BuildServiceProvider();
    }
}