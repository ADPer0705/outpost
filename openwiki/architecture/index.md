# Files

- [Architecture overview](overview.md) - How Outpost is assembled from a single Go binary into ingress, multiplexer, supervisor, interceptor, vault, audit and control-plane packages, and which boundaries the code actually enforces.
- [Request lifecycle](request-lifecycle.md) - Step-by-step path of a POST /mcp call through authentication, JSON-RPC dispatch, policy interception, upstream session acquisition, ID remapping and audit recording, including every early-return branch.
- [Runtime model, concurrency and shutdown](runtime-model.md) - The goroutines, mutexes, channels and drop policies that keep Outpost running, plus the exact signal handling and shutdown ordering, including known races.
