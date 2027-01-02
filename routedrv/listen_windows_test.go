//go:build windows && (amd64 || arm64)

package routedrv

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

// answerFrom leaves the source address to the system.
func answerFrom(_ *testing.T, c *net.UDPConn) {
	go func() {
		buf := make([]byte, 64)
		for {
			n, peer, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDPAddrPort(buf[:n], peer)
		}
	}()
}

// The answer of a listener leaves by the uplink that the peer came in by,
// although the tunnel covers the peer, and the guard lets it through.
func TestNativeListeners(t *testing.T) {
	if os.Getenv("TUNX_PRIVILEGED_CI") != "1" {
		t.Skip("requires a disposable elevated CI runner")
	}
	const rule = "tunx-ci-listeners"
	if out, err := exec.CommandContext(t.Context(), "netsh", "advfirewall", "firewall", "add", "rule", "name="+rule, "dir=in", "action=allow", "remoteip=198.18.0.0/16,2001:db8::/32").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule).Run() // the context of the test has ended
	})
	dev := openCIDevice(t)
	_, _, g := openCIPolicy(t, dev.(interface{ Name() string }).Name(), ciPolicy())
	in := openInbound(t, dev)
	in.round("no block", false, true)
	// The system chooses the way of a UDP answer by its destination alone, so
	// the socket has to be bound to the uplink.
	in.skip = func(u *inboundUplink, l inboundTarget) bool { return l.UDP && u != in.uplinks[1] }
	link := in.uplinks[1].gateways[0].Link
	index, err := transportIndex(link)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range in.echoes {
		raw, e := c.SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		if e = BindSocket(ciPolicy(), []string{"udp4", "udp6"}[i], index, raw); e != nil {
			t.Fatal(e)
		}
	}
	in.round("no block", true, true)
	if err := g.SetBlock(true); err != nil {
		t.Fatal(err)
	}
	in.round("blocked", false, true)
	in.round("blocked", true, true)
}
