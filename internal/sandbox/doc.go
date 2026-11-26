// Package sandbox augments Bubblewrap stdio upstreams on Linux with seccomp-bpf
// syscall filtering, Landlock filesystem access confinement, memory/FD rlimits,
// and Unix-socket domain-allowlisted egress proxies inside --unshare-net.
package sandbox
