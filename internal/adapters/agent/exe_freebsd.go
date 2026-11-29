package agent

import "net"

// peerExecutable is nil on FreeBSD: golang.org/x/sys/unix exposes no peer
// pid for a local socket (its Xucred hides cr_pid), so the agent cannot tell
// which executable a client runs and serves keys to any process of the user.
var peerExecutable func(net.Conn) (string, error)
