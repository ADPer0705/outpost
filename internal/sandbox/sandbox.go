package sandbox

import "net"

// =============================================================================
// Shared constants & helpers
// =============================================================================

// Container mount paths bind-mounted inside Bubblewrap (`bwrap`).
const (
	// ContainerShimPath is the fixed read-only mount path inside `bwrap`
	// for the Outpost binary (`/.outpost-exec`) when [RunShim] is enabled.
	ContainerShimPath = "/.outpost-exec"

	// ContainerEgressSockPath is the fixed read-only mount path inside
	// `bwrap` for the host [EgressProxy] Unix domain socket.
	ContainerEgressSockPath = "/.outpost-egress.sock"
)

// closeWrite half-closes the write side of c when supported (`CloseWrite`),
// falling back to closing the connection so duplex relays terminate cleanly.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
