namespace DPorch.Runtime.Networking.Security;

/// <summary>
///     What a source pipeline tells a target pipeline during the discovery handshake.
/// </summary>
/// <param name="Source"> The source pipeline's name and the GUID it will stamp on its messages. </param>
/// <param name="SessionKey">
///     The key the source will encrypt its messages with for this run, or <c> null </c> when the pipelines run
///     without a graph secret. Generated fresh each time the source starts and never written to disk.
/// </param>
public sealed record HandshakeRequest(InputSourcePipelineInfo Source, byte[]? SessionKey);
