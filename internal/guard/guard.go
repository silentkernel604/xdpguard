package guard

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// DefaultPinPath is where the maps live, so that bans survive restarts of
// xdpguard and other commands can change them while it runs.
const DefaultPinPath = "/sys/fs/bpf/xdpguard"

// Maps are the program's maps.
type Maps struct {
	BlocklistV4, BlocklistV6, Config, ProtectedPorts, SynState, StatsMap *ebpf.Map
}

// Guard is the loaded program and its maps.
type Guard struct {
	Maps
	Program *ebpf.Program // nil when opened from pinned maps only
	link    link.Link
}

// Load loads the program. With a pin path, maps are pinned there, and maps
// already pinned there are reused, keeping their bans.
func Load(pinPath string) (*Guard, error) {
	spec, err := loadXdpguard()
	if err != nil {
		return nil, err
	}
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	if err := spec.Variables["hash_seed"].Set(binary.NativeEndian.Uint64(seed[:])); err != nil {
		return nil, fmt.Errorf("set hash seed: %w", err)
	}
	opts := &ebpf.CollectionOptions{}
	if pinPath != "" {
		if err := ensureBPFFS(pinPath); err != nil {
			return nil, err
		}
		if err := dropStaleRateState(pinPath, spec.Maps["syn_state"]); err != nil {
			return nil, err
		}
		for name, m := range spec.Maps {
			if !strings.HasPrefix(name, ".") { // not .rodata and the like
				m.Pinning = ebpf.PinByName
			}
		}
		opts.Maps.PinPath = pinPath
	}
	var objs xdpguardObjects
	if err := spec.LoadAndAssign(&objs, opts); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("verifier rejected the program: %+v", verr)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	return &Guard{Program: objs.Xdpguard, Maps: Maps{
		BlocklistV4: objs.BlocklistV4, BlocklistV6: objs.BlocklistV6, Config: objs.Config,
		ProtectedPorts: objs.ProtectedPorts, SynState: objs.SynState, StatsMap: objs.Stats,
	}}, nil
}

// dropStaleRateState removes a pinned syn_state whose layout differs from
// this program's (left by an older version), so that loading doesn't fail.
// It only holds rate-limit timers, which are safe to lose; bans are never
// removed this way.
func dropStaleRateState(pinPath string, want *ebpf.MapSpec) error {
	path := filepath.Join(pinPath, "syn_state")
	m, err := ebpf.LoadPinnedMap(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := m.Info()
	m.Close()
	if err != nil {
		return err
	}
	if info.Type == want.Type && info.KeySize == want.KeySize &&
		info.ValueSize == want.ValueSize && info.MaxEntries == want.MaxEntries {
		return nil
	}
	return os.Remove(path)
}

// Open opens the maps pinned by a running xdpguard.
func Open(pinPath string) (*Guard, error) {
	open := func(name string) (*ebpf.Map, error) {
		m, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no xdpguard maps in %s: is xdpguard run active?", pinPath)
		}
		return m, err
	}
	g := &Guard{}
	for name, dst := range map[string]**ebpf.Map{
		"blocklist_v4": &g.BlocklistV4, "blocklist_v6": &g.BlocklistV6, "config": &g.Config,
		"protected_ports": &g.ProtectedPorts, "syn_state": &g.SynState, "stats": &g.StatsMap,
	} {
		m, err := open(name)
		if err != nil {
			g.Close()
			return nil, err
		}
		*dst = m
	}
	return g, nil
}

// Mode is how the program is attached.
type Mode string

const (
	Auto    Mode = "auto"    // native, falling back to generic
	Native  Mode = "native"  // in the driver: fast, needs driver support
	Generic Mode = "generic" // after the driver: works everywhere, slower
)

// Attach attaches the program to an interface and returns the mode used.
func (g *Guard) Attach(iface string, mode Mode) (Mode, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}
	try := func(flags link.XDPAttachFlags) error {
		l, err := link.AttachXDP(link.XDPOptions{Program: g.Program, Interface: ifc.Index, Flags: flags})
		if err == nil {
			g.link = l
		}
		return err
	}
	switch mode {
	case Native:
		return Native, try(link.XDPDriverMode)
	case Generic:
		return Generic, try(link.XDPGenericMode)
	default:
		if err := try(link.XDPDriverMode); err == nil {
			return Native, nil
		}
		return Generic, try(link.XDPGenericMode)
	}
}

// Close detaches the program and closes the maps. Pinned maps stay.
func (g *Guard) Close() error {
	var errs []error
	if g.link != nil {
		errs = append(errs, g.link.Close())
	}
	if g.Program != nil {
		errs = append(errs, g.Program.Close())
	}
	for _, m := range []*ebpf.Map{g.BlocklistV4, g.BlocklistV6, g.Config, g.ProtectedPorts, g.SynState, g.StatsMap} {
		if m != nil {
			errs = append(errs, m.Close())
		}
	}
	return errors.Join(errs...)
}

// Unpin removes the pinned maps, so the next start begins empty.
func (g *Guard) Unpin() error {
	var errs []error
	for _, m := range []*ebpf.Map{g.BlocklistV4, g.BlocklistV6, g.Config, g.ProtectedPorts, g.SynState, g.StatsMap} {
		if m != nil && m.IsPinned() {
			errs = append(errs, m.Unpin())
		}
	}
	return errors.Join(errs...)
}

func ensureBPFFS(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/bpf", &st); err != nil || st.Type != unix.BPF_FS_MAGIC {
		if err := unix.Mount("bpf", "/sys/fs/bpf", "bpf", 0, ""); err != nil {
			return fmt.Errorf("mount bpffs on /sys/fs/bpf: %w", err)
		}
	}
	return os.MkdirAll(dir, 0o700)
}

// Clock: the kernel compares bans with CLOCK_BOOTTIME, which keeps counting
// during suspend and is not changed by setting the wall clock.

func bootNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return uint64(ts.Nano())
}

func toBoot(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	d := time.Until(t)
	if d <= 0 {
		return 1 // already expired
	}
	return bootNow() + uint64(d)
}

func fromBoot(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(int64(ns) - int64(bootNow())))
}

func v4Key(p netip.Prefix) xdpguardLpmV4Key {
	a := p.Addr().As4()
	return xdpguardLpmV4Key{Prefixlen: uint32(p.Bits()), Addr: binary.NativeEndian.Uint32(a[:])}
}

func v6Key(p netip.Prefix) xdpguardLpmV6Key {
	return xdpguardLpmV6Key{Prefixlen: uint32(p.Bits()), Addr: p.Addr().As16()}
}

// Normalize returns the network of an address or prefix, with IPv4-mapped
// IPv6 turned into IPv4.
func Normalize(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// Ban blocks a network until the given time, or for ever if it is zero.
// Banning a network again replaces its expiry.
func (g *Guard) Ban(p netip.Prefix, until time.Time) error {
	p = Normalize(p)
	v := xdpguardBan{Expires: toBoot(until)}
	if p.Addr().Is4() {
		k := v4Key(p)
		return g.BlocklistV4.Put(&k, &v)
	}
	k := v6Key(p)
	return g.BlocklistV6.Put(&k, &v)
}

// Unban removes a ban. Removing a ban that does not exist is not an error.
func (g *Guard) Unban(p netip.Prefix) error {
	p = Normalize(p)
	var err error
	if p.Addr().Is4() {
		k := v4Key(p)
		err = g.BlocklistV4.Delete(&k)
	} else {
		k := v6Key(p)
		err = g.BlocklistV6.Delete(&k)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// BanEntry is one ban.
type BanEntry struct {
	Prefix  netip.Prefix
	Expires time.Time // zero: permanent
	Expired bool
}

// Bans lists all bans, including expired ones not yet swept.
func (g *Guard) Bans() ([]BanEntry, error) {
	now := bootNow()
	var out []BanEntry
	add := func(p netip.Prefix, b xdpguardBan) {
		out = append(out, BanEntry{Prefix: p, Expires: fromBoot(b.Expires), Expired: b.Expires != 0 && b.Expires <= now})
	}
	var k4 xdpguardLpmV4Key
	var b xdpguardBan
	it := g.BlocklistV4.Iterate()
	for it.Next(&k4, &b) {
		var a [4]byte
		binary.NativeEndian.PutUint32(a[:], k4.Addr)
		add(netip.PrefixFrom(netip.AddrFrom4(a), int(k4.Prefixlen)), b)
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	var k6 xdpguardLpmV6Key
	it = g.BlocklistV6.Iterate()
	for it.Next(&k6, &b) {
		add(netip.PrefixFrom(netip.AddrFrom16(k6.Addr), int(k6.Prefixlen)), b)
	}
	return out, it.Err()
}

// Sweep deletes expired bans and returns how many it deleted. The kernel
// already ignores them; this only frees the map entries.
func (g *Guard) Sweep() (int, error) {
	bans, err := g.Bans()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, b := range bans {
		if b.Expired {
			if err := g.Unban(b.Prefix); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// SetRateLimit allows perSecond new TCP connections per source to the
// protected ports, plus a burst of extra ones. perSecond 0 disables it.
func (g *Guard) SetRateLimit(perSecond float64, burst int) error {
	cfg := xdpguardGuardConfig{}
	if perSecond > 0 {
		cfg.SynIntervalNs = uint64(float64(time.Second) / perSecond)
		cfg.SynBurstNs = cfg.SynIntervalNs * uint64(burst)
	}
	return g.Config.Put(uint32(0), &cfg)
}

// SetProtectedPorts replaces the ports whose new connections are limited.
func (g *Guard) SetProtectedPorts(ports []uint16) error {
	var k uint16
	var v uint8
	var old []uint16
	it := g.ProtectedPorts.Iterate()
	for it.Next(&k, &v) {
		old = append(old, k)
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, p := range old {
		if err := g.ProtectedPorts.Delete(p); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	for _, p := range ports {
		if err := g.ProtectedPorts.Put(p, uint8(1)); err != nil {
			return err
		}
	}
	return nil
}

// Counter is packets and bytes for one verdict.
type Counter struct{ Packets, Bytes uint64 }

// Verdicts, in the order of the stats map.
var Verdicts = []string{"pass", "drop_blocked", "drop_rate", "pass_unparsed"}

// Stats returns the counters summed over all CPUs, by verdict.
func (g *Guard) Stats() (map[string]Counter, error) {
	out := map[string]Counter{}
	for i, name := range Verdicts {
		var perCPU []xdpguardCounter
		if err := g.StatsMap.Lookup(uint32(i), &perCPU); err != nil {
			return nil, err
		}
		var c Counter
		for _, x := range perCPU {
			c.Packets += x.Packets
			c.Bytes += x.Bytes
		}
		out[name] = c
	}
	return out, nil
}
