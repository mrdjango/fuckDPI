package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func cmdStart(args []string) error {
	cfg := loadConfig()
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	bind := fs.String("bind", cfg.Bind, "proxy listen address")
	port := fs.Int("port", cfg.Port, "local HTTP proxy port")
	socksPort := fs.Int("socks-port", cfg.SocksPort, "local SOCKS5 proxy port")
	socksAuth := fs.String("socks-auth", cfg.socksAuthFlag(), "SOCKS5 credentials as user:pass (empty = no auth)")
	httpMod := fs.String("http-mod", strings.Join(cfg.HTTPMods, ","), "plain-HTTP tweaks (dcsmix)")
	fakeTTL := fs.Int("fake-ttl", cfg.FakeTTL, "TTL of the fake packet (root only)")
	fakeMD5 := fs.Bool("fake-md5", cfg.FakeMD5, "add the TCP MD5 signature to the fake packet (root only)")
	fakeSNI := fs.String("fake-sni", cfg.FakeSNI, "SNI used in the fake packet (root only)")
	strategy := fs.String("strategy", cfg.Strategy, "desync strategy")
	mode := fs.String("mode", cfg.Mode, "proxy (no root) or packet (root)")
	hosts := fs.String("hosts", cfg.Hosts, "host=ip,ip mappings separated by semicolons")
	doh := fs.String("doh", strings.Join(cfg.DoH, ","), "comma-separated DoH endpoints")
	timeout := fs.Int("timeout", cfg.TimeoutSec, "per-request timeout in seconds")
	dryRun := fs.Bool("dry-run", false, "packet mode: print commands only")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg.Bind = *bind
	cfg.Port = *port
	cfg.SocksPort = *socksPort
	cfg.Strategy = *strategy
	cfg.Mode = *mode
	cfg.TimeoutSec = *timeout
	cfg.DoH = splitList(*doh)
	if _, err := parseHosts(*hosts); err != nil {
		return err
	}
	cfg.Hosts = *hosts

	user, pass, err := splitSocksAuth(*socksAuth)
	if err != nil {
		return err
	}
	cfg.SocksUser, cfg.SocksPass = user, pass
	cfg.FakeTTL = *fakeTTL
	cfg.FakeMD5 = *fakeMD5
	cfg.FakeSNI = strings.TrimSpace(*fakeSNI)
	cfg.HTTPMods = splitList(*httpMod)
	for _, m := range cfg.HTTPMods {
		if !httpModNames[strings.ToLower(m)] {
			return fmt.Errorf("unknown --http-mod %q (available: dcsmix)", m)
		}
	}
	cfg.normalize()

	if cfg.Mode != modeProxy && cfg.Mode != modePacket {
		return fmt.Errorf("unknown mode %q (use proxy or packet)", cfg.Mode)
	}
	if cfg.SocksPort == cfg.Port {
		return fmt.Errorf("HTTP and SOCKS ports must differ (both are %d)", cfg.Port)
	}

	if cfg.Mode == modePacket {
		return startPacket(cfg, *dryRun)
	}

	st, ok := ParseStrategy(cfg.Strategy)
	if !ok {
		return fmt.Errorf("unknown strategy %q (see: nulldpi strategies)", cfg.Strategy)
	}
	if st.RequiresRoot() && !hasNetRaw() {
		return fmt.Errorf("strategy %q injects raw packets and needs root or CAP_NET_RAW; re-run with sudo", cfg.Strategy)
	}

	if pid, running := isAlive(); running {
		return fmt.Errorf("already running (pid %d); use \"restart\" or \"stop\"", pid)
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	if err := startDaemon(cfg); err != nil {
		return err
	}
	waitUntilReady(cfg.Port, 5*time.Second)
	waitUntilReady(cfg.SocksPort, 5*time.Second)
	printRunning(cfg)
	return nil
}

func cmdRestart(args []string) error {
	cfg := loadConfig()
	if pid, running := isAlive(); running {
		fmt.Printf("stopping pid %d ...\n", pid)
		_ = stopDaemon()
	}
	// Rebuild arguments from saved config; allow overrides.
	newArgs := []string{
		"--bind", cfg.Bind,
		"--port", strconv.Itoa(cfg.Port),
		"--socks-port", strconv.Itoa(cfg.SocksPort),
		"--socks-auth", cfg.socksAuthFlag(),
		"--http-mod", strings.Join(cfg.HTTPMods, ","),
		"--fake-ttl", strconv.Itoa(cfg.FakeTTL),
		"--fake-md5=" + strconv.FormatBool(cfg.FakeMD5),
		"--fake-sni", cfg.FakeSNI,
		"--strategy", cfg.Strategy,
		"--mode", cfg.Mode,
		"--hosts", cfg.Hosts,
		"--doh", strings.Join(cfg.DoH, ","),
		"--timeout", strconv.Itoa(cfg.TimeoutSec),
	}
	newArgs = append(newArgs, args...)
	return cmdStart(newArgs)
}

func cmdStop(args []string) error {
	cfg := loadConfig()
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cfg.Mode == modePacket {
		return stopPacket()
	}
	if pid, running := isAlive(); running {
		if err := stopDaemon(); err != nil {
			return err
		}
		fmt.Printf("stopped (pid %d)\n", pid)
		return nil
	}
	_ = os.Remove(pidPath())
	fmt.Println("not running")
	return nil
}

func cmdStatus(args []string) error {
	cfg := loadConfig()
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Printf("mode:      %s\n", cfg.Mode)
	fmt.Printf("privileges: %s\n", privilegeSummary())
	fmt.Printf("strategy:  %s\n", cfg.Strategy)
	fmt.Printf("DoH:       %s\n", strings.Join(cfg.DoH, ", "))
	if cfg.SocksUser != "" {
		fmt.Printf("socks auth: on (user %s)\n", cfg.SocksUser)
	} else {
		fmt.Println("socks auth: off")
	}
	if len(cfg.HTTPMods) > 0 {
		fmt.Printf("http mods: %s\n", strings.Join(cfg.HTTPMods, ", "))
	}
	if n := defaultMemory().count(); n > 0 {
		fmt.Printf("learned:   %d host(s) with a site-specific strategy\n", n)
	}

	pid, running := isAlive()
	if !running {
		fmt.Println("status:    stopped")
		return nil
	}
	fmt.Printf("status:    running (pid %d)\n", pid)

	if cfg.Mode == modePacket {
		fmt.Println("interception: nftables table inet nulldpi + NFQUEUE 200 (packet engine)")
		fmt.Println("note:      packet mode affects the whole machine")
		return nil
	}

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		fmt.Printf("proxy:     http://%s\n", addr)
	} else {
		fmt.Printf("proxy:     port %d is not accepting connections (%v)\n", cfg.Port, err)
	}
	socksAddr := fmt.Sprintf("127.0.0.1:%d", cfg.SocksPort)
	if c, err := net.DialTimeout("tcp", socksAddr, time.Second); err == nil {
		c.Close()
		fmt.Printf("socks5:    socks5://%s\n", socksAddr)
	} else {
		fmt.Printf("socks5:    port %d is not accepting connections (%v)\n", cfg.SocksPort, err)
	}
	fmt.Println()
	fmt.Println("client setup (shell-wide):")
	fmt.Printf("  export https_proxy=http://%s\n", addr)
	fmt.Printf("  export http_proxy=http://%s\n", addr)
	fmt.Printf("  export ALL_PROXY=socks5://%s\n", socksAddr)
	fmt.Println("  (browsers and many apps need the proxy set in their own settings)")
	fmt.Println()
	fmt.Println("verify with: nulldpi test")
	return nil
}

func cmdServe(args []string) error {
	cfg := loadConfig()
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	bind := fs.String("bind", cfg.Bind, "proxy listen address")
	port := fs.Int("port", cfg.Port, "listen port")
	socksPort := fs.Int("socks-port", cfg.SocksPort, "SOCKS5 listen port")
	socksAuth := fs.String("socks-auth", cfg.socksAuthFlag(), "SOCKS5 credentials as user:pass")
	httpMod := fs.String("http-mod", strings.Join(cfg.HTTPMods, ","), "plain-HTTP tweaks")
	fakeTTL := fs.Int("fake-ttl", cfg.FakeTTL, "TTL of the fake packet")
	fakeMD5 := fs.Bool("fake-md5", cfg.FakeMD5, "TCP MD5 signature on the fake packet")
	fakeSNI := fs.String("fake-sni", cfg.FakeSNI, "SNI used in the fake packet")
	strategy := fs.String("strategy", cfg.Strategy, "desync strategy")
	hosts := fs.String("hosts", cfg.Hosts, "host=ip,ip mappings separated by semicolons")
	doh := fs.String("doh", strings.Join(cfg.DoH, ","), "DoH endpoints")
	timeout := fs.Int("timeout", cfg.TimeoutSec, "timeout seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, ok := ParseStrategy(*strategy)
	if !ok {
		return fmt.Errorf("unknown strategy %q", *strategy)
	}
	if st.RequiresRoot() && !hasNetRaw() {
		return fmt.Errorf("strategy %q needs root or CAP_NET_RAW", *strategy)
	}
	fake := fakeOptions{TTL: *fakeTTL, MD5: *fakeMD5, SNI: strings.TrimSpace(*fakeSNI)}
	resolver := NewResolver(splitList(*doh), time.Duration(*timeout)*time.Second)
	hostMap, err := parseHosts(*hosts)
	resolver.hosts = hostMap
	if err != nil {
		return err
	}

	user, pass, err := splitSocksAuth(*socksAuth)
	if err != nil {
		return err
	}

	p, err := NewProxy(net.JoinHostPort(*bind, strconv.Itoa(*port)), st, resolver)
	if err != nil {
		return err
	}
	p.httpMods = make(map[string]bool)
	for _, m := range splitList(*httpMod) {
		p.httpMods[strings.ToLower(m)] = true
	}
	p.fakeOpts = fake
	socks, err := NewSocksServer(net.JoinHostPort(*bind, strconv.Itoa(*socksPort)), st, resolver)
	if err != nil {
		p.Close()
		return err
	}
	socks.user, socks.pass = user, pass
	socks.fakeOpts = fake
	if err := os.WriteFile(pidPath(), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "warning: cannot write pid file:", err)
	}
	defer os.Remove(pidPath())

	fmt.Printf("nulldpi proxy listening on http://%s and socks5://%s, strategy=%s\n", p.Addr(), socks.Addr(), st.Raw)
	go func() {
		if err := socks.Serve(); err != nil {
			fmt.Fprintln(os.Stderr, "socks server:", err)
		}
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		shutdownCtx, c2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer c2()
		_ = socks.Close()
		_ = p.Shutdown(shutdownCtx)
	}()

	err = p.Serve()
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func startDaemon(cfg Config) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := exec.Command(exe, "serve",
		"--bind", cfg.Bind,
		"--port", strconv.Itoa(cfg.Port),
		"--socks-port", strconv.Itoa(cfg.SocksPort),
		"--socks-auth", cfg.socksAuthFlag(),
		"--http-mod", strings.Join(cfg.HTTPMods, ","),
		"--fake-ttl", strconv.Itoa(cfg.FakeTTL),
		"--fake-md5="+strconv.FormatBool(cfg.FakeMD5),
		"--fake-sni", cfg.FakeSNI,
		"--strategy", cfg.Strategy,
		"--hosts", cfg.Hosts,
		"--doh", strings.Join(cfg.DoH, ","),
		"--timeout", strconv.Itoa(cfg.TimeoutSec),
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = detachSysProcAttr()
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return os.WriteFile(pidPath(), []byte(strconv.Itoa(pid)), 0o644)
}

func stopDaemon() error {
	pid, ok := readPID()
	if !ok {
		return nil
	}
	if !processAlive(pid) {
		_ = os.Remove(pidPath())
		return nil
	}
	if err := terminateProcess(pid); err != nil {
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			_ = os.Remove(pidPath())
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	killProcess(pid)
	_ = os.Remove(pidPath())
	return nil
}

func isAlive() (int, bool) {
	pid, ok := readPID()
	if !ok {
		return 0, false
	}
	if !processAlive(pid) {
		return pid, false
	}
	return pid, true
}

func waitUntilReady(port int, timeout time.Duration) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func printRunning(cfg Config) {
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	socksAddr := fmt.Sprintf("127.0.0.1:%d", cfg.SocksPort)
	fmt.Printf("started: http://%s and socks5://%s (strategy %s, no root)\n", addr, socksAddr, cfg.Strategy)
	if cfg.SocksUser != "" {
		fmt.Printf("socks5 requires auth: %s:***\n", cfg.SocksUser)
	}
	fmt.Println()
	fmt.Println("use it with:")
	fmt.Printf("  export https_proxy=http://%s\n", addr)
	fmt.Printf("  export http_proxy=http://%s\n", addr)
	fmt.Printf("  export ALL_PROXY=socks5://%s\n", socksAddr)
	fmt.Println("or configure the proxy manually in your browser/app.")
	fmt.Println("check the result: nulldpi test")
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
