# DPorch Architecture

This document describes the core architectural patterns, threading model, and design decisions in DPorch.

## Table of Contents
- [Core Design Patterns](#core-design-patterns)
- [Pipeline Lifecycle](#pipeline-lifecycle)
- [Step Types and Data Flow](#step-types-and-data-flow)
- [Threading Model](#threading-model)
- [Builder Pattern](#builder-pattern)
- [Network Discovery](#network-discovery)
- [Link Security](#link-security)
- [Python Integration](#python-integration)
- [Dependency Injection](#dependency-injection)
- [Error Handling](#error-handling)

## Core Design Patterns

DPorch uses the **Builder pattern** for pipeline construction and a **three-stage lifecycle** for pipeline execution.

### Builder + Factory Pattern

**Related files:**
- [`IPipelineBuilder`](../src/DPorch.Core/IPipelineBuilder.cs) - Builder interface
- [`IPipeline`](../src/DPorch.Core/IPipeline.cs) - Pipeline interface
- [`IStep`](../src/DPorch.Core/Steps/IStep.cs) - Base step interface
- [`PipelineBuilder`](../src/DPorch.Core/Classes/PipelineBuilder.cs) - Builder implementation
- [`RuntimeServices`](../src/DPorch.Runtime/RuntimeServices.cs) - DI configuration

- `IPipelineBuilder` constructs `IPipeline` instances using a fluent API
- Builders are injected with factory delegates for creating concrete `IStep` implementations
- `RuntimeServices` configures the dependency injection container with all factory implementations
- Factory delegates decouple the Core layer from Runtime implementations

## Pipeline Lifecycle

**Related files:**
- [`Pipeline`](../src/DPorch.Core/Classes/Pipeline.cs) - Core pipeline implementation
- [`TcpInputStep`](../src/DPorch.Runtime/Steps/TcpInputStep.cs) - TCP input step
- [`TcpOutputStep`](../src/DPorch.Runtime/Steps/TcpOutputStep.cs) - TCP output step
- [`PythonScriptStep`](../src/DPorch.Runtime/Steps/PythonScriptStep.cs) - Python script step

Each pipeline runs on an isolated thread with three distinct stages:

### 1. Awake Stage
**Purpose:** Initialize resources required for processing.

**What happens:**
- Executes on the isolated pipeline thread (not the client thread)
- Called once before iteration begins
- Performs UDP discovery, binds & connects TCP sockets, and creates Python Modules
- Failures throw exceptions to prevent invalid iteration state

**Examples:**
- `TcpInputStep` binds a socket and performs UDP discovery
- `PythonScriptStep` loads Python modules and validates function signatures
- `TcpOutputStep` discovers target pipelines and connects sockets

### 2. Iterating Stage
**Purpose:** Continuously process data until cancellation is requested.

**What happens:**
- Runs in a continuous loop checking the cancellation token
- Each iteration executes steps sequentially (see [Data Flow](#data-flow))
- Loop continues until `CancellationToken` is signaled
- Cancellation is also checked between steps, so an in-flight iteration is abandoned at the next check instead of running to completion

### 3. End Stage
**Purpose:** Clean up resources and any other user-defined end logic before thread termination.

**What happens:**
- Called once after the iteration loop stops because of cancellation
- Skipped when `Awake()` or an iteration fails with any other exception (see [Error Handling](#error-handling))
- Steps release resources (close sockets, dispose objects, terminate threads)
- Exceptions are logged, set on `exitTcs`, and rethrown from the pipeline thread

**Examples:**
- `TcpInputStep` joins the background receiver thread
- `PythonScriptStep` optionally calls the user's `end()` function
- `TcpOutputStep` completes its send queue and joins the background sender thread

## Step Types and Data Flow

**Related files:**
- [`IStep`](../src/DPorch.Core/Steps/IStep.cs) - Base step interface
- [`IInputStep`](../src/DPorch.Core/Steps/IInputStep.cs) - Input step interface
- [`IDeserializeStep`](../src/DPorch.Core/Steps/IDeserializeStep.cs) - Deserialize step interface
- [`IScriptStep`](../src/DPorch.Core/Steps/IScriptStep.cs) - Script step interface
- [`ISerializeStep`](../src/DPorch.Core/Steps/ISerializeStep.cs) - Serialize step interface
- [`IOutputStep`](../src/DPorch.Core/Steps/IOutputStep.cs) - Output step interface

All steps implement `IStep` with `Awake()` and `End()` methods. Specialized step interfaces define iteration behavior:

### Step Interface Hierarchy

```
IStep (base interface)
├── IInputStep       - Receives serialized data from network
├── IDeserializeStep - Converts bytes to objects
├── IScriptStep      - Processes data via user scripts
├── ISerializeStep   - Converts objects to bytes
└── IOutputStep      - Sends serialized data to network
```

### Data Flow in Iteration

```
InputStep.Receive()
    ↓ Dictionary<string, byte[]>
DeserializeStep.Deserialize()
    ↓ object?
ScriptStep[0].InvokeStepFunction()
    ↓ object?
ScriptStep[1].InvokeStepFunction()
    ↓ object? (continue for all script steps)
ScriptStep[n].InvokeStepFunction()
    ↓ object?
SerializeStep.Serialize()
    ↓ byte[]?
OutputStep.Send()
```

### Step Configuration Requirements

- **A pipeline name** must be assigned via `SetName()`
- **At least one `IScriptStep`** is required (validated in `Pipeline.ValidateSteps()`)
- **Input/Deserialize pairing:** If `InputStep` exists, `DeserializeStep` must exist (and vice versa)
- **Serialize/Output pairing:** If `SerializeStep` exists, `OutputStep` must exist (and vice versa)
- Validation occurs during `IPipeline.TryStart()`, not during `IPipelineBuilder.Build()`

## Threading Model

**Related files:**
- [`Pipeline`](../src/DPorch.Core/Classes/Pipeline.cs) - Thread management and lifecycle

### Pipeline Thread Creation

1. Client calls `IPipeline.TryStart(TaskCompletionSource exitTcs, CancellationToken cancelTkn)`
2. Pipeline validates configuration via `ValidateSteps()`
3. A new background thread is created and started
4. Thread signals startup via internal `TaskCompletionSource`
5. `TryStart()` waits up to 5 seconds for thread startup confirmation
6. Returns `true` if thread started successfully, `false` otherwise

### Thread Communication

- **Client → Pipeline:** `CancellationToken` signals when to stop iterating
- **Pipeline → Client:** `TaskCompletionSource` signals when thread has completed
- **Thread Startup:** Internal `TaskCompletionSource` confirms thread started successfully

### Cancellation Behavior

When cancellation is requested:
1. The iteration loop stops, either because its condition (`!cancelTkn.IsCancellationRequested`) becomes false or because an `OperationCanceledException` is thrown mid-iteration
2. Mid-iteration, `cancelTkn.ThrowIfCancellationRequested()` runs after each step and blocking steps such as `TcpInputStep.Receive()` throw when cancelled, so the remaining steps of the current iteration do not run
3. `EndSteps()` is called to clean up all resources
4. `exitTcs.SetResult()` signals completion to client
5. Thread terminates

### Step Thread Safety

- Each step receives the same `CancellationToken` via `StepCancellationToken` property
- Steps check the token during blocking operations (network I/O, queue waits)
- Background threads in steps (e.g., `TcpInputStep` receiver thread) also use the token
- Steps are not thread-safe across multiple pipelines (each pipeline has its own step instances)

## Builder Pattern

**Related files:**
- [`PipelineBuilder`](../src/DPorch.Core/Classes/PipelineBuilder.cs) - Fluent API implementation
- [`IPipelineBuilder`](../src/DPorch.Core/IPipelineBuilder.cs) - Builder interface

### Fluent API Design

```csharp
var pipeline = builder
    .SetName("my_pipeline")
    .SetInputStep("my_pipeline", sourcePipesCount: 2, discoveryPort: 5000, "Ethernet", ["Wi-Fi"])
    .SetDeserializeStep()
    .AddScriptStep("script1", "def step(x): return x * 2")
    .AddScriptStep("script2", "def step(x): return x + 10")
    .SetSerializeStep()
    .SetOutputStep("my_pipeline", ["target1", "target2"], 5000, ["Ethernet"])
    .Build();
```

### Factory Delegates

`PipelineBuilder` is constructed with factory delegates for each step type:

```csharp
public PipelineBuilder(
    IPipeline pipelineObj,
    Func<string, int, int, string, string[], IInputStep> inStepFac,
    Func<ISerializeStep> serialStepFac,
    Func<string, string, IScriptStep> scrStepFac,
    Func<IDeserializeStep> deserialStepFac,
    Func<string, string[], int, IOutputStep> outStepFac)
```

When a `Set*Step()` or `AddScriptStep()` method is called, the builder invokes the appropriate factory delegate to create the concrete implementation and assigns it to the `IPipeline` instance.


## Network Discovery

**Related files:**
- [`TcpInputStep`](../src/DPorch.Runtime/Steps/TcpInputStep.cs) - Input pipeline discovery
- [`TcpOutputStep`](../src/DPorch.Runtime/Steps/TcpOutputStep.cs) - Output pipeline discovery
- [`UdpBeacon`](../src/DPorch.Runtime/Networking/UdpBeacon.cs) - UDP beacon broadcaster
- [`UdpFinder`](../src/DPorch.Runtime/Networking/UdpFinder.cs) - UDP beacon listener
- [`BeaconInfo`](../src/DPorch.Runtime/Networking/BeaconInfo.cs) - Beacon message format
- [`InputSourcePipelineInfo`](../src/DPorch.Runtime/Networking/InputSourcePipelineInfo.cs) - Source info message

### Discovery Process

Pipelines discover each other on the local network using UDP beacons and TCP connections:

1. **Input Pipeline (Receiver):**
   - Binds a `PullSocket` to a random TCP port
   - Creates a `UdpBeacon`, which opens a separate `TcpListener` for handshakes and broadcasts `BeaconInfo(name, listenerPort)` via UDP on the discovery port
   - Waits for expected number of source pipelines to complete the [discovery handshake](#discovery-handshake) on the listener
   - Receives a `HandshakeRequest` from each source: its `InputSourcePipelineInfo(name, guid)` and, with a graph secret, its session key
   - Sends back the `PullSocket` TCP URI as acknowledgement
   - Stores source GUIDs for message routing and builds an `InboundMessageGate` that checks every incoming message
   - A connection that fails the handshake is logged and ignored, and the beacon keeps waiting

2. **Output Pipeline (Sender):**
   - Creates a new GUID and, with a graph secret, a new random 256-bit session key
   - Creates a `UdpFinder` listening on the discovery port for target pipeline beacons. Packets that are not valid beacons are ignored
   - Waits to discover each target pipeline's beacon, one target at a time
   - Connects to each beacon's listener port and runs the discovery handshake, sending its `HandshakeRequest`
   - Receives TCP URI acknowledgement from each target
   - A beacon that fails the handshake is logged and skipped (it is retried after two seconds), and the finder keeps listening for a genuine beacon with that name
   - Connects `PushSocket` to all target TCP URIs

### Message Format

Messages use a two-frame NetMQ format:
- **Frame 0:** Source pipeline GUID (16 bytes) for identification
- **Frame 1:** `version (1 byte) | counter (8 bytes, big-endian) | body`
  - **Version 1:** the body is the serialized data payload (pickle format). Used when running without a graph secret
  - **Version 2:** the body is the payload encrypted with AES-256-GCM, followed by the 16-byte authentication tag

The GUID allows receivers to identify which source sent each message and route it correctly. The counter starts at 0 for every run of a sending pipeline and increases by one per message. A message is numbered and encrypted once and the same bytes are sent to every target.

### Network Interfaces

Only `TcpInputStep` uses network interface names (e.g., "Ethernet", "Wi-Fi"):
- **`inNetIface`:** The `PullSocket` binds to this interface's first non-loopback IPv4 address
- **`outNetIfaces`:** Passed to `UdpBeacon`, which broadcasts on each of these interfaces that is operational

`TcpOutputStep` takes no interface names. Its `UdpFinder` listens for beacons on all interfaces (`IPAddress.Any`), and the `inNetIfaces` argument of `IPipelineBuilder.SetOutputStep()` is not forwarded to the output step factory.

## Link Security

**Related files** (all in [`Networking/Security`](../src/DPorch.Runtime/Networking/Security)):
- [`GraphSecret`](../src/DPorch.Runtime/Networking/Security/GraphSecret.cs) - Generates and parses the shared secret
- [`DiscoveryHandshake`](../src/DPorch.Runtime/Networking/Security/DiscoveryHandshake.cs) - Authenticated exchange between finder and beacon
- [`HandshakeRequest`](../src/DPorch.Runtime/Networking/Security/HandshakeRequest.cs) - What a source sends its target: identity and session key
- [`IMessageCipher`](../src/DPorch.Runtime/Networking/Security/IMessageCipher.cs), [`AesGcmMessageCipher`](../src/DPorch.Runtime/Networking/Security/AesGcmMessageCipher.cs), [`PlaintextMessageCipher`](../src/DPorch.Runtime/Networking/Security/PlaintextMessageCipher.cs) - Seal and open a message body
- [`MessageEnvelope`](../src/DPorch.Runtime/Networking/Security/MessageEnvelope.cs) - Packs and unpacks `version | counter | body`
- [`OutboundMessageProtector`](../src/DPorch.Runtime/Networking/Security/OutboundMessageProtector.cs) - Sender side: numbers and seals each message
- [`InboundMessageVerifier`](../src/DPorch.Runtime/Networking/Security/InboundMessageVerifier.cs), [`MessageSequenceTracker`](../src/DPorch.Runtime/Networking/Security/MessageSequenceTracker.cs) - Receiver side, per source: opens a message and checks its counter
- [`InboundMessageGate`](../src/DPorch.Runtime/Networking/Security/InboundMessageGate.cs) - Receiver side: routes a message to its source's verifier, and logs and counts drops
- [`RunSecurity`](../src/DPorch.CLI/RunSecurity.cs) - Decides in the CLI whether a pipeline may run and with which secret

Incoming data is deserialized with `pickle`, which can execute code, so a pipeline must not deserialize anything from a peer it cannot trust. Link security therefore sits in the TCP steps, in front of the message queue: a message is authenticated on the background receive thread before it is queued and long before `PickleDeserializeStep` sees it. It is not a pipeline step, and DPorch.Core is not aware of it.

Only .NET's built-in `System.Security.Cryptography` is used (`AesGcm`, `HKDF`, `ECDiffieHellman`, `RandomNumberGenerator`).

### Keys

| Key | Lifetime | Where it lives | Purpose |
|---|---|---|---|
| Graph secret (32 random bytes) | Until the user replaces it | Preferences file as Base64 (`graph_secret`) | Proves membership of the graph during the handshake. Never sent and never used to encrypt data directly |
| Ephemeral ECDH keys (P-256) | One handshake | Memory | Give each handshake unique keys, so a recorded handshake cannot be replayed, or decrypted later if the secret leaks |
| Handshake keys (2 × 32 bytes) | One handshake | Memory | Encrypt the request and the acknowledgement, one key per direction |
| Session key (32 random bytes) | One run of a sending pipeline | Memory, on the sender and its targets | Encrypts every data message of that sender |

A sender creates its session key in `TcpOutputStep.Awake()`, next to its GUID. Because both are new for every run, a counter value is never used twice with the same key.

The graph secret reaches the steps through `RuntimeServices.GetServiceProvider(graphSecret)`, which passes it to the `TcpInputStep` and `TcpOutputStep` factory lambdas. `null` means no secret: the steps then use the same code paths with `PlaintextMessageCipher` and an unauthenticated handshake.

### Discovery Handshake

`UdpFinder` (initiator) and `UdpBeacon` (responder) run `DiscoveryHandshake` over the TCP connection to the beacon's listener. Every frame is prefixed with its length as a 4-byte big-endian integer (at most 4096 bytes), and the whole exchange must finish within five seconds.

1. **Initiator → responder:** protocol version, mode (secure or insecure), target pipeline name, ephemeral public key
2. **Responder → initiator:** protocol version, mode, ephemeral public key
3. **Both** derive the handshake keys:
   - `ikm` = ECDH agreement of the two ephemeral keys, hashed with SHA-256
   - `prk` = `HKDF-Extract(ikm, salt: graph secret)`
   - one key per direction = `HKDF-Expand(prk, info: direction label + SHA-256(frame 1 + frame 2))`
4. **Initiator → responder:** the `HandshakeRequest` (name, GUID, session key), encrypted with AES-256-GCM using the hash of frames 1 and 2 as associated data
5. **Responder → initiator:** the acknowledgement (the `PullSocket` URI), encrypted the same way with the other key

What this provides:
- **Mutual authentication.** Deriving the keys requires the graph secret, so a peer without it cannot produce a request the target accepts, or an acknowledgement the source accepts.
- **No replay and forward secrecy.** The keys depend on fresh ephemeral keys from both sides, which are discarded afterwards.
- **No redirection.** The target name is part of frame 1 and therefore of the key derivation, and a beacon refuses a handshake meant for another pipeline.
- **No downgrade.** Both sides state their mode in the first two frames and refuse a peer in the other mode. The log on each side says which side lacks the secret.

Without a graph secret, the same frames are exchanged with empty keys and frames 4 and 5 in the clear.

### Receiving a Message

`TcpInputStep`'s background thread hands every received message to `InboundMessageGate.TryAccept()` and only queues what it accepts. The checks run in this order:

1. The message has exactly two frames, and frame 0 is a 16-byte GUID
2. The GUID belongs to a source that completed the handshake
3. Frame 1 has a header, and its version matches this pipeline's mode (a plaintext message is never accepted by a pipeline with a graph secret)
4. The body decrypts and authenticates with that source's session key. The nonce is the counter, and the GUID and version are the associated data, so none of them can be altered
5. The counter is checked against the next one expected from that source:
   - **equal:** accepted
   - **greater:** accepted, and a warning reports how many messages were missed
   - **smaller:** dropped as a replay or duplicate

A message that fails any check is dropped and counted. The first drop and every 1000th are logged as warnings and the rest at trace level. A dropped message never faults the pipeline.

### What Is Not Covered

- The graph secret proves membership only. Any holder can claim any pipeline name
- The secret is stored unencrypted in the preferences file
- Discovery beacons (`BeaconInfo`) are unauthenticated UDP broadcasts. A forged beacon cannot complete the handshake, but pipeline names and listener ports are visible on the network
- A source that connects after discovery has finished is not admitted, and a restarted pipeline cannot rejoin a running graph

## Python Integration

**Related files:**
- [`PythonScriptStep`](../src/DPorch.Runtime/Steps/PythonScriptStep.cs) - Python script execution
- [`PythonGIL`](../src/DPorch.Runtime/Python/PythonGIL.cs) - GIL management and module operations
- [`PythonDllLocator`](../src/DPorch.Runtime/Python/PythonDllLocator.cs) - Finds a Python DLL when no path is set
- [`IManagedPythonVariable`](../src/DPorch.Runtime/Python/ManagedVariables/IManagedPythonVariable.cs) - Managed variable interface
- [`DeltaTimePythonVariable`](../src/DPorch.Runtime/Python/ManagedVariables/DeltaTimePythonVariable.cs) - Delta time variable implementation

### PythonScriptStep Design

`PythonScriptStep` integrates user Python scripts using Python.NET:

**Module Loading:**
- Each script becomes a Python module named after its file name (e.g. `generate_number.py`), which is also its `PythonGil` module cache key
- Top-level code executes once during `Awake()`
- Module state persists across iterations

**Function Requirements:**
- `step()` function is required with 0 or 1 parameters
- `end()` function is optional with 0 parameters
- Parameter count is validated during `Awake()`

**Execution Flow:**
```python
# Awake stage - executed once
x = 0  # Module-level state persists

def step(data):
    global x
    x += 1
    return data * x

# End stage - optional cleanup
def end():
    print(f"Processed {x} iterations")
```

### Managed Variables

Managed variables (e.g., `DeltaTimePythonVariable`) provide C# values to Python:
- Variables implement `IManagedPythonVariable` interface
- Initialized during `Awake()` if defined in the module's global scope
- Updated after each `InvokeStepFunction()` call
- Allow sharing state between C# and Python (e.g., timing information)

### PythonGil Class

`PythonGil` manages the Global Interpreter Lock:
- All Python operations automatically acquire the GIL
- Module cache prevents redundant module creation
- `None` property provides efficient access to Python's None
- Thread-safe for concurrent pipeline execution

**Initialization:**
```csharp
PythonGil.Initialize(pythonDllPath, projRootDir, logger);
```

**Module Operations:**
```csharp
// Pass source code to execute, or null code plus an import name to load from sys.path
PythonGil.AddModule(moduleCacheKey, moduleCode, moduleImportName);
PyObject result = PythonGil.CallFunction(moduleCacheKey, "step", argument);
```

Python's `sys.stdout` and `sys.stderr` are redirected to the .NET console once, inside `Initialize()`.

### Locating the Python DLL

`RunCommand` calls `PythonDllLocator.Find()` when the `python_dll_path` preference is blank, and the setup wizard offers the result as its default answer. The search order is:
1. The directories in `PATH`, in order. The first one with a usable DLL is selected
2. The installations registered under `Software\Python` in the Windows registry (PEP 514). The newest usable version is selected

A DLL is usable if its directory also contains `python.exe`, its version is within the range Python.NET supports (`PythonDllLocator.MinSupportedVersion` to `MaxSupportedVersion`), and it is built for the processor architecture of the current process. DLLs that fail the last two checks are listed in the error if nothing usable is found. `RunCommand` does not save the located path.

A path that is set is never replaced, because scripts may depend on the packages of that installation. `RunCommand` checks it with `PythonDllLocator.GetStatus()` first. If it is missing, unsupported or for another architecture, the run stops with an error that names a usable DLL if one is found.

## Dependency Injection

**Related files:**
- [`RuntimeServices`](../src/DPorch.Runtime/RuntimeServices.cs) - DI container configuration
- [`ConsoleLogger`](../src/DPorch.Core/Classes/Logging/ConsoleLogger.cs) - Console logger implementation
- [`ILogger`](../src/DPorch.Core/Logging/ILogger.cs) - Logger interface
- [`PickleSerializeStep`](../src/DPorch.Runtime/Steps/PickleSerializeStep.cs) - Pickle serialization
- [`PickleDeserializeStep`](../src/DPorch.Runtime/Steps/PickleDeserializeStep.cs) - Pickle deserialization

`RuntimeServices.GetServiceProvider(byte[]? graphSecret = null)` configures all dependencies. The optional graph secret is captured by the two TCP step lambdas (see [Link Security](#link-security)):

```csharp
var serviceCollection = new ServiceCollection();

// Logger configuration
serviceCollection.AddTransient<ILogger, ConsoleLogger>(sp => {
    var log = new ConsoleLogger();
    log.MinimumLogLevel = ILogger.DefaultMinimumLogLevel;
    return log;
});

// Pipeline builder with factory delegates
serviceCollection.AddTransient<IPipelineBuilder, PipelineBuilder>(sp => {
    var builder = new PipelineBuilder(
        new Pipeline(),
        (pipeName, srcPipesCount, discoverPort, inNetIface, outNetIfaces) => 
            new TcpInputStep(pipeName, srcPipesCount, discoverPort, inNetIface, outNetIfaces, sp.GetRequiredService<ILogger>(),
                graphSecret),
        () => new PickleSerializeStep(),
        (name, code) => new PythonScriptStep(name, code, [new DeltaTimePythonVariable()], sp.GetRequiredService<ILogger>()),
        () => new PickleDeserializeStep(),
        (pipeName, outTargPipes, discoveryPort) => 
            new TcpOutputStep(pipeName, outTargPipes, discoveryPort, sp.GetRequiredService<ILogger>(), graphSecret)
    );

    // The pipeline's logger is assigned through the builder, not the Pipeline constructor
    builder.SetLogger(sp.GetRequiredService<ILogger>());

    return builder;
});

return serviceCollection.BuildServiceProvider();
```

### Adding New Step Types

When implementing new step types:
1. Create interface inheriting from `IStep` in DPorch.Core
2. Create concrete implementation in DPorch.Runtime
3. Add factory delegate parameter to `PipelineBuilder` constructor
4. Add factory creation lambda to `RuntimeServices` configuration
5. Add builder method to `IPipelineBuilder` interface

## Error Handling

### Startup Errors
- Validation failures in `TryStart()` return `false` and set exception on `exitTcs`
- Resource acquisition failures in `Awake()` throw exceptions, preventing iteration
- Thread startup timeout (5 seconds) returns `false`

### Iteration Errors
- Exceptions other than `OperationCanceledException` thrown by `Awake()` or an iteration are logged and set on `exitTcs` for client handling
- `EndSteps()` is **not** called in this case, because the steps may be in an invalid state for end logic
- Thread terminates immediately afterwards

### End Stage Errors
- Exceptions in `End()` are logged and set on `exitTcs` if it has not already completed
- The exception is then rethrown from the pipeline thread

### Network Errors
- A failed discovery handshake is logged as a warning and discovery continues, on both the beacon and the finder
- A received message that is malformed, from an unknown sender, in the wrong mode, not authentic or a replay is dropped and logged, and the pipeline continues (see [Receiving a Message](#receiving-a-message))
- `dporch run` refuses to start a pipeline with sources or targets when no valid graph secret is set, unless `--insecure` is passed

---

*Last updated: January 2, 2027*
