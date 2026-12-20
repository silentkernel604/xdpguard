// Command xdpguard drops traffic from blocked networks and rate-limits new
// TCP connections per source, using an XDP program.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/spf13/cobra"

	"github.com/silentkernel604/xdpguard/internal/guard"
)

var pinPath string

func main() {
	root := &cobra.Command{
		Use:           "xdpguard",
		Short:         "Drop traffic from blocked networks and rate-limit new TCP connections with XDP",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&pinPath, "pin", guard.DefaultPinPath, "bpffs directory for the maps")
	root.AddCommand(runCmd(), banCmd(), unbanCmd(), listCmd(), statsCmd())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+format+"\n", args...)
}

func runCmd() *cobra.Command {
	var (
		iface, mode, metrics string
		rate                 float64
		burst                int
		ports                []uint
		blocklists           []string
		cleanup              bool
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Attach to an interface and enforce bans until stopped",
		Example: `  xdpguard run --iface eth0 --port 22 --syn-rate 5 --syn-burst 20
  xdpguard run --iface eth0 --blocklist feeds/drop.txt --metrics :9435`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if iface == "" {
				return errors.New("--iface is required")
			}
			_ = rlimit.RemoveMemlock()
			g, err := guard.Load(pinPath)
			if err != nil {
				return err
			}
			defer func() {
				if cleanup {
					g.Unpin()
				}
				g.Close()
				logf("detached from %s", iface)
			}()
			var portList []uint16
			for _, p := range ports {
				if p == 0 || p > 65535 {
					return fmt.Errorf("invalid port %d", p)
				}
				portList = append(portList, uint16(p))
			}
			if err := g.SetProtectedPorts(portList); err != nil {
				return err
			}
			if err := g.SetRateLimit(rate, burst); err != nil {
				return err
			}
			for _, path := range blocklists {
				n, err := banFile(g, path, time.Time{})
				if err != nil {
					return err
				}
				logf("loaded %d networks from %s", n, path)
			}
			used, err := g.Attach(iface, guard.Mode(mode))
			if err != nil {
				return fmt.Errorf("attach to %s: %w", iface, err)
			}
			if bans, err := g.Bans(); err == nil {
				logf("attached to %s in %s mode, %d bans active", iface, used, len(bans))
			}
			if rate > 0 && len(ports) > 0 {
				logf("new TCP connections to %v limited to %g/s per source, burst %d", ports, rate, burst)
			}
			if metrics != "" {
				srv := &http.Server{Addr: metrics, Handler: metricsHandler(g)}
				go func() {
					if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						logf("metrics: %v", err)
					}
				}()
				defer srv.Close()
				logf("metrics on http://%s/metrics", metrics)
			}
			tick := time.NewTicker(10 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-cmd.Context().Done():
					return nil
				case <-tick.C:
					if n, err := g.Sweep(); err != nil {
						logf("sweep: %v", err)
					} else if n > 0 {
						logf("removed %d expired bans", n)
					}
				}
			}
		},
	}
	f := cmd.Flags()
	f.StringVarP(&iface, "iface", "i", "", "network interface to protect")
	f.StringVar(&mode, "mode", "auto", "attach mode: auto, native or generic")
	f.UintSliceVarP(&ports, "port", "p", nil, "TCP port whose new connections are rate limited (repeatable)")
	f.Float64Var(&rate, "syn-rate", 0, "new connections per second allowed per source (0: no limit)")
	f.IntVar(&burst, "syn-burst", 10, "extra new connections a source may make at once")
	f.StringSliceVar(&blocklists, "blocklist", nil, "file of addresses or CIDRs to ban permanently (repeatable)")
	f.StringVar(&metrics, "metrics", "", "serve Prometheus metrics on this address, e.g. :9435")
	f.BoolVar(&cleanup, "cleanup", false, "remove all bans on exit instead of keeping them for the next run")
	return cmd
}

func openPinned() (*guard.Guard, error) {
	_ = rlimit.RemoveMemlock()
	return guard.Open(pinPath)
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// banFile bans every address or CIDR in a file: one per line, with '#'
// or ';' comments, as in common blocklist feeds.
func banFile(g *guard.Guard, path string, until time.Time) (int, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		r = f
	}
	sc := bufio.NewScanner(r)
	n, line := 0, 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexAny(text, "#;"); i >= 0 {
			text = text[:i]
		}
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		p, err := parsePrefix(strings.Fields(text)[0])
		if err != nil {
			return n, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if err := g.Ban(p, until); err != nil {
			return n, err
		}
		n++
	}
	return n, sc.Err()
}

func banCmd() *cobra.Command {
	var (
		duration time.Duration
		files    []string
	)
	cmd := &cobra.Command{
		Use:   "ban [ADDRESS|CIDR]...",
		Short: "Block addresses or networks, for a time or permanently",
		Example: `  xdpguard ban 203.0.113.7 --for 30m
  xdpguard ban 198.51.100.0/24 2001:db8:bad::/48
  xdpguard ban -f feeds/drop.txt`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && len(files) == 0 {
				return errors.New("give addresses, CIDRs or -f FILE")
			}
			g, err := openPinned()
			if err != nil {
				return err
			}
			defer g.Close()
			var until time.Time
			if duration > 0 {
				until = time.Now().Add(duration)
			}
			for _, a := range args {
				p, err := parsePrefix(a)
				if err != nil {
					return err
				}
				if err := g.Ban(p, until); err != nil {
					return err
				}
			}
			n := len(args)
			for _, path := range files {
				m, err := banFile(g, path, until)
				n += m
				if err != nil {
					return err
				}
			}
			what := "permanently"
			if duration > 0 {
				what = "for " + duration.String()
			}
			fmt.Printf("banned %d %s\n", n, what)
			return nil
		},
	}
	cmd.Flags().DurationVar(&duration, "for", 0, "ban duration, e.g. 30m (default: permanent)")
	cmd.Flags().StringSliceVarP(&files, "file", "f", nil, "file of addresses or CIDRs, - for stdin (repeatable)")
	return cmd
}

func unbanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unban ADDRESS|CIDR...",
		Short: "Remove bans; the CIDR must match the one banned",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			g, err := openPinned()
			if err != nil {
				return err
			}
			defer g.Close()
			for _, a := range args {
				p, err := parsePrefix(a)
				if err != nil {
					return err
				}
				if err := g.Unban(p); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func listCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List bans",
		RunE: func(cmd *cobra.Command, _ []string) error {
			g, err := openPinned()
			if err != nil {
				return err
			}
			defer g.Close()
			bans, err := g.Bans()
			if err != nil {
				return err
			}
			sort.Slice(bans, func(i, j int) bool { return bans[i].Prefix.String() < bans[j].Prefix.String() })
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "NETWORK\tEXPIRES")
			for _, b := range bans {
				exp := "never"
				switch {
				case b.Expired:
					exp = "expired"
				case !b.Expires.IsZero():
					exp = b.Expires.Format(time.RFC3339) + " (in " + time.Until(b.Expires).Round(time.Second).String() + ")"
				}
				fmt.Fprintf(w, "%s\t%s\n", b.Prefix, exp)
			}
			return w.Flush()
		},
	}
}

func statsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stats",
		Short: "Show packet counters by verdict",
		RunE: func(cmd *cobra.Command, _ []string) error {
			g, err := openPinned()
			if err != nil {
				return err
			}
			defer g.Close()
			stats, err := g.Stats()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', tabwriter.AlignRight)
			fmt.Fprintln(w, "VERDICT\tPACKETS\tBYTES\t")
			for _, v := range guard.Verdicts {
				fmt.Fprintf(w, "%s\t%d\t%d\t\n", v, stats[v].Packets, stats[v].Bytes)
			}
			return w.Flush()
		},
	}
}

// metricsHandler serves the counters in the Prometheus text format.
func metricsHandler(g *guard.Guard) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		stats, err := g.Stats()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bans, err := g.Bans()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		active := 0
		for _, b := range bans {
			if !b.Expired {
				active++
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintln(w, "# HELP xdpguard_packets_total Packets seen, by verdict.")
		fmt.Fprintln(w, "# TYPE xdpguard_packets_total counter")
		for _, v := range guard.Verdicts {
			fmt.Fprintf(w, "xdpguard_packets_total{verdict=%q} %d\n", v, stats[v].Packets)
		}
		fmt.Fprintln(w, "# HELP xdpguard_bytes_total Bytes seen, by verdict.")
		fmt.Fprintln(w, "# TYPE xdpguard_bytes_total counter")
		for _, v := range guard.Verdicts {
			fmt.Fprintf(w, "xdpguard_bytes_total{verdict=%q} %d\n", v, stats[v].Bytes)
		}
		fmt.Fprintln(w, "# HELP xdpguard_bans Active bans.")
		fmt.Fprintln(w, "# TYPE xdpguard_bans gauge")
		fmt.Fprintf(w, "xdpguard_bans %d\n", active)
	})
	return mux
}
