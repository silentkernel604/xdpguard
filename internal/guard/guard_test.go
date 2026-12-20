package guard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

// load loads the program without pinning, or skips the test when the
// machine cannot load eBPF (not root, or a kernel without BPF).
func load(t *testing.T) *Guard {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF needs root: run with sudo")
	}
	_ = rlimit.RemoveMemlock()
	g, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	return g
}

// run passes one packet through the program in the kernel and returns the
// XDP action.
func run(t *testing.T, g *Guard, pkt []byte) uint32 {
	t.Helper()
	ret, err := g.Program.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

// setSource rewrites the source of an IPv4 packet from packet.
func setSource(pkt []byte, src netip.Addr) {
	a := src.As4()
	copy(pkt[14+12:], a[:])
}

type tcpFlags struct{ syn, ack bool }

var syn = &tcpFlags{syn: true}

// packet builds an Ethernet frame from src to dst. With flags it carries a
// TCP header to port; without, a UDP-like payload.
func packet(src, dst string, port uint16, flags *tcpFlags) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	eth := make([]byte, 14)
	var l3 []byte
	proto := byte(17) // UDP
	if flags != nil {
		proto = 6
	}
	if s.Is4() {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		l3 = make([]byte, 20)
		l3[0] = 0x45
		l3[8] = 64
		l3[9] = proto
		a, b := s.As4(), d.As4()
		copy(l3[12:], a[:])
		copy(l3[16:], b[:])
	} else {
		binary.BigEndian.PutUint16(eth[12:], 0x86DD)
		l3 = make([]byte, 40)
		l3[0] = 0x60
		l3[6] = proto
		l3[7] = 64
		a, b := s.As16(), d.As16()
		copy(l3[8:], a[:])
		copy(l3[24:], b[:])
	}
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], 40000)
	binary.BigEndian.PutUint16(l4[2:], port)
	if flags != nil {
		l4[12] = 5 << 4
		if flags.syn {
			l4[13] |= 0x02
		}
		if flags.ack {
			l4[13] |= 0x10
		}
	}
	pkt := append(append(eth, l3...), l4...)
	// Fill in the IPv4 total length / IPv6 payload length.
	if s.Is4() {
		binary.BigEndian.PutUint16(pkt[16:], uint16(len(l3)+len(l4)))
	} else {
		binary.BigEndian.PutUint16(pkt[18:], uint16(len(l4)))
	}
	return pkt
}

func TestBlocklist(t *testing.T) {
	g := load(t)
	must(t, g.Ban(netip.MustParsePrefix("198.51.100.0/24"), time.Time{}))
	must(t, g.Ban(netip.MustParsePrefix("203.0.113.7/32"), time.Now().Add(time.Hour)))
	must(t, g.Ban(netip.MustParsePrefix("192.0.2.9/32"), time.Now().Add(-time.Second))) // expired
	must(t, g.Ban(netip.MustParsePrefix("2001:db8:bad::/48"), time.Time{}))
	must(t, g.Ban(netip.MustParsePrefix("::ffff:192.0.2.200/128"), time.Time{})) // IPv4-mapped

	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"address in a banned /24", packet("198.51.100.42", "10.0.0.1", 22, syn), xdpDrop},
		{"banned address, UDP", packet("203.0.113.7", "10.0.0.1", 53, nil), xdpDrop},
		{"neighbour of a banned address", packet("203.0.113.8", "10.0.0.1", 22, syn), xdpPass},
		{"expired ban", packet("192.0.2.9", "10.0.0.1", 22, syn), xdpPass},
		{"IPv4-mapped ban applies to IPv4", packet("192.0.2.200", "10.0.0.1", 80, nil), xdpDrop},
		{"address in a banned IPv6 /48", packet("2001:db8:bad:1::5", "2001:db8::1", 443, syn), xdpDrop},
		{"other IPv6 network", packet("2001:db8:900d::5", "2001:db8::1", 443, syn), xdpPass},
		{"destination is banned, not source", packet("10.0.0.1", "198.51.100.42", 22, syn), xdpPass},
	}
	for _, c := range cases {
		if got := run(t, g, c.pkt); got != c.want {
			t.Errorf("%s: action %d, want %d", c.name, got, c.want)
		}
	}

	must(t, g.Unban(netip.MustParsePrefix("198.51.100.0/24")))
	if got := run(t, g, packet("198.51.100.42", "10.0.0.1", 22, syn)); got != xdpPass {
		t.Errorf("after unban: action %d, want pass", got)
	}
	if err := g.Unban(netip.MustParsePrefix("198.51.100.0/24")); err != nil {
		t.Errorf("unbanning twice: %v", err)
	}

	bans, err := g.Bans()
	must(t, err)
	got := map[string]bool{}
	for _, b := range bans {
		got[b.Prefix.String()] = b.Expired
	}
	want := map[string]bool{"203.0.113.7/32": false, "192.0.2.9/32": true, "2001:db8:bad::/48": false, "192.0.2.200/32": false}
	if len(got) != len(want) {
		t.Errorf("bans = %v, want %v", got, want)
	}
	for k, v := range want {
		if e, ok := got[k]; !ok || e != v {
			t.Errorf("ban %s: present=%v expired=%v, want expired=%v", k, ok, e, v)
		}
	}
	n, err := g.Sweep()
	must(t, err)
	if n != 1 {
		t.Errorf("swept %d bans, want 1", n)
	}
}

func TestSynRateLimit(t *testing.T) {
	g := load(t)
	must(t, g.SetProtectedPorts([]uint16{22}))
	must(t, g.SetRateLimit(1, 3)) // 1 per second, burst of 3 extra

	attacker := packet("198.51.100.1", "10.0.0.1", 22, syn)
	passed := 0
	for i := 0; i < 10; i++ {
		if run(t, g, attacker) == xdpPass {
			passed++
		}
	}
	// The first SYN plus the burst; the test runs well within a second.
	if passed != 4 {
		t.Errorf("%d of 10 SYNs passed, want 4", passed)
	}
	if got := run(t, g, packet("198.51.100.2", "10.0.0.1", 22, syn)); got != xdpPass {
		t.Error("another source was limited too")
	}
	if got := run(t, g, packet("198.51.100.1", "10.0.0.1", 22, &tcpFlags{ack: true})); got != xdpPass {
		t.Error("packets of established connections were limited")
	}
	if got := run(t, g, packet("198.51.100.1", "10.0.0.1", 443, syn)); got != xdpPass {
		t.Error("an unprotected port was limited")
	}
	v6 := packet("2001:db8::66", "2001:db8::1", 22, syn)
	passed = 0
	for i := 0; i < 10; i++ {
		if run(t, g, v6) == xdpPass {
			passed++
		}
	}
	if passed != 4 {
		t.Errorf("IPv6: %d of 10 SYNs passed, want 4", passed)
	}

	must(t, g.SetRateLimit(0, 0))
	if got := run(t, g, attacker); got != xdpPass {
		t.Error("rate limit 0 did not disable limiting")
	}
}

// A flood from many new sources, more than the table holds, must not reset
// the limit of a source that is already limited, and must not be limited
// itself: each new source sends one SYN.
func TestSynRateLimitManySources(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	g := load(t)
	must(t, g.SetProtectedPorts([]uint16{22}))
	// One SYN per 100 s, so the attacker can't earn SYNs back while the
	// flood runs.
	must(t, g.SetRateLimit(0.01, 3))

	attacker := packet("198.51.100.1", "10.0.0.1", 22, syn)
	for i := 0; i < 4; i++ {
		run(t, g, attacker)
	}
	if run(t, g, attacker) != xdpDrop {
		t.Fatal("attacker not limited after its burst")
	}

	const sources = 600_000 // over twice the table's 262144 entries
	limited := 0
	pkt := packet("100.64.0.0", "10.0.0.1", 22, syn)
	for i := 0; i < sources; i++ {
		src := netip.AddrFrom4([4]byte{100, 64 + byte(i>>16), byte(i >> 8), byte(i)})
		setSource(pkt, src)
		if run(t, g, pkt) != xdpPass {
			limited++
		}
	}
	if limited != 0 {
		t.Errorf("%d of %d one-SYN sources were limited", limited, sources)
	}
	if run(t, g, attacker) != xdpDrop {
		t.Error("the flood of new sources reset the attacker's limit")
	}
}

func TestOddPackets(t *testing.T) {
	g := load(t)
	must(t, g.Ban(netip.MustParsePrefix("0.0.0.0/0"), time.Time{}))
	must(t, g.Ban(netip.MustParsePrefix("::/0"), time.Time{}))

	arp := packet("198.51.100.1", "10.0.0.1", 0, nil)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)

	vlan := packet("198.51.100.1", "10.0.0.1", 22, syn)
	tagged := append(append(append([]byte{}, vlan[:12]...), 0x81, 0x00, 0x00, 0x64), vlan[12:]...)

	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"ARP is not IP", arp, xdpPass},
		{"Ethernet header only", packet("198.51.100.1", "10.0.0.1", 22, syn)[:14], xdpPass},
		{"truncated IPv4 header", packet("198.51.100.1", "10.0.0.1", 22, syn)[:20], xdpPass},
		{"VLAN-tagged IPv4 is still filtered", tagged, xdpDrop},
		{"IPv6 is filtered", packet("2001:db8::1", "2001:db8::2", 22, syn), xdpDrop},
	}
	for _, c := range cases {
		if got := run(t, g, c.pkt); got != c.want {
			t.Errorf("%s: action %d, want %d", c.name, got, c.want)
		}
	}

	stats, err := g.Stats()
	must(t, err)
	if stats["drop_blocked"].Packets != 2 || stats["pass_unparsed"].Packets != 3 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77/24":        "192.0.2.0/24",
		"::ffff:192.0.2.1/128": "192.0.2.1/32",
		"::ffff:10.0.0.0/104":  "10.0.0.0/8",
		"2001:db8::1/64":       "2001:db8::/64",
	} {
		if got := Normalize(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("Normalize(%s) = %s, want %s", in, got, want)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			t.Fatalf("%+v", verr)
		}
		t.Fatal(err)
	}
}

// Loading with a pin path keeps bans across loads, lets Open reach the
// maps, and replaces a syn_state pinned by an older version (an LRU hash).
func TestPinned(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF needs root: run with sudo")
	}
	_ = rlimit.RemoveMemlock()
	dir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("xdpguard-test-%d", os.Getpid()))
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.MkdirAll(dir, 0o700))

	old, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 16, ValueSize: 8, MaxEntries: 1024})
	must(t, err)
	must(t, old.Pin(filepath.Join(dir, "syn_state")))
	old.Close()

	g, err := Load(dir)
	must(t, err)
	ban := netip.MustParsePrefix("192.0.2.0/24")
	must(t, g.Ban(ban, time.Time{}))
	g.Close()

	g, err = Load(dir)
	must(t, err)
	defer g.Close()
	if info, err := g.SynState.Info(); err != nil || info.Type != ebpf.Array {
		t.Errorf("syn_state not replaced: %v %v", info, err)
	}
	o, err := Open(dir)
	must(t, err)
	defer o.Close()
	bans, err := o.Bans()
	must(t, err)
	if len(bans) != 1 {
		t.Errorf("bans after reload: %v, want %s", bans, ban)
	}
}
