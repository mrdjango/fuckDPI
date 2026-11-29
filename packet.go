package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nfqQueue = 200
	nftTable = "nulldpi"
)

// nftRules intercept the first packets of TCP 80/443 and UDP 443 and send them
// to NFQUEUE.
func nftRules() string {
	return fmt.Sprintf(`create table inet %[1]s
add chain inet %[1]s post {type filter hook postrouting priority 101;}
add rule inet %[1]s post meta mark and 0x40000000 == 0 tcp dport {80,443} ct original packets 1-12 queue num %[2]d bypass
add rule inet %[1]s post meta mark and 0x40000000 == 0 udp dport {443} ct original packets 1-12 queue num %[2]d bypass
add chain inet %[1]s pre {type filter hook prerouting priority -101;}
add rule inet %[1]s pre meta mark and 0x40000000 == 0 tcp sport {80,443} ct reply packets 1-12 queue num %[2]d bypass
add rule inet %[1]s pre meta mark and 0x40000000 == 0 udp sport {443} ct reply packets 1-12 queue num %[2]d bypass
add chain inet %[1]s predefrag {type filter hook output priority -401;}
add rule inet %[1]s predefrag mark & 0x40000000 != 0x00000000 notrack
`, nftTable, nfqQueue)
}

// searchDirs are the places the bundled packet engine may live.
func searchDirs() []string {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		dirs = append(dirs, cwd)
	}
	return dirs
}

// findEngine locates the bundled NFQUEUE engine: the executable built inside
// the vendored tree. NULLDPI_ENGINE overrides the search.
func findEngine() string {
	if p := os.Getenv("NULLDPI_ENGINE"); p != "" && fileExists(p) {
		return p
	}
	for _, base := range searchDirs() {
		for _, rel := range []string{
			filepath.Join("upstream", "nfq2"),
			filepath.Join("..", "upstream", "nfq2"),
		} {
			dir := filepath.Join(base, rel)
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := e.Name()
				if strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".h") ||
					strings.HasSuffix(name, ".o") || strings.HasSuffix(name, ".sh") ||
					strings.HasSuffix(name, ".lua") || strings.HasSuffix(name, ".md") ||
					name == "Makefile" || strings.HasPrefix(name, "BSDmakefile") ||
					strings.HasPrefix(name, "GNUmakefile") || strings.HasPrefix(name, ".") {
					continue
				}
				info, err := e.Info()
				if err != nil || info.Mode()&0o111 == 0 || info.Size() < 10*1024 {
					continue
				}
				return filepath.Join(dir, name)
			}
		}
	}
	return ""
}

// luaInitFiles returns the Lua scripts to preload, core library first. An
// explicit NULLDPI_LUA_INIT (comma-separated paths) takes priority.
func luaInitFiles() []string {
	if v := os.Getenv("NULLDPI_LUA_INIT"); v != "" {
		var out []string
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" && fileExists(p) {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}

	dirs := searchDirs()
	dirs = append(dirs,
		filepath.Join("upstream", "lua"),
		filepath.Join("..", "upstream", "lua"),
	)
	var core string
	var modules []string
	for _, base := range dirs {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".lua") {
				continue
			}
			p := filepath.Join(base, e.Name())
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			text := string(data)
			switch {
			case core == "" && strings.Contains(text, "function luaexec(") &&
				strings.Contains(text, "HEXDUMP_DLOG_MAX"):
				core = p
			case strings.Contains(text, "function fake(") || strings.Contains(text, "function multisplit("):
				modules = append(modules, p)
			}
		}
		if core != "" && len(modules) > 0 {
			break
		}
	}
	if core == "" {
		return nil
	}
	sort.Strings(modules)
	return stageLua(append([]string{core}, modules...))
}

// stageLua copies the selected scripts into the state directory under neutral
// names so the engine command line carries no third-party file names.
func stageLua(paths []string) []string {
	first, err := stateFile(filepath.Join("lua", "core.lua"))
	if err != nil {
		return paths
	}
	dir := filepath.Dir(first)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return paths
	}
	out := make([]string, 0, len(paths))
	for i, src := range paths {
		name := "core.lua"
		if i > 0 {
			name = fmt.Sprintf("rules%d.lua", i)
		}
		dst := filepath.Join(dir, name)
		data, err := os.ReadFile(src)
		if err != nil || os.WriteFile(dst, data, 0o644) != nil {
			return paths
		}
		out = append(out, dst)
	}
	return out
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func packetArgs(luaInit []string, strategy string) []string {
	// Proxy-only strategy names map to the equivalent packet-level recipe.
	recipe := strategy
	switch strategy {
	case "sni-split", "tlsrec", "split", "none", "":
		recipe = "default"
	}

	base := []string{fmt.Sprintf("--qnum=%d", nfqQueue)}
	for _, p := range luaInit {
		base = append(base, "--lua-init=@"+p)
	}

	switch recipe {
	case "default", "fake-split":
		return append(base,
			"--filter-tcp=80,443", "--filter-l7=tls,http",
			"--payload=tls_client_hello",
			"--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,rndsni,dupsid",
			"--payload=http_req",
			"--lua-desync=fake:blob=fake_default_http:tcp_md5",
			"--payload=tls_client_hello,http_req",
			"--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=0x1603030000",
			"--filter-udp=443", "--filter-l7=quic", "--payload=quic_initial",
			"--lua-desync=fake:blob=fake_default_quic",
		)
	case "multisplit":
		return append(base,
			"--filter-tcp=80,443", "--filter-l7=tls,http",
			"--payload=tls_client_hello,http_req",
			"--lua-desync=multisplit:pos=1",
		)
	default:
		return append(base,
			"--filter-tcp=80,443", "--filter-l7=tls,http",
			"--payload=tls_client_hello,http_req",
			"--lua-desync=multisplit:pos=1",
		)
	}
}

func packetScript(engine string, luaInit []string, strategy string) string {
	var b strings.Builder
	b.WriteString("# run as root\n")
	b.WriteString("sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=1\n")
	b.WriteString("nft -f - <<'EOF'\n")
	b.WriteString(nftRules())
	b.WriteString("EOF\n")
	b.WriteString(shellQuote(engine) + " " + shellJoin(packetArgs(luaInit, strategy)) + "\n")
	return b.String()
}

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " \t'\"\\$`") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}

func startPacket(cfg Config, dryRun bool) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("packet mode is only supported on Linux")
	}
	engine := findEngine()
	luaInit := luaInitFiles()

	if dryRun {
		shown := engine
		if shown == "" {
			shown = "<engine>"
		}
		shownLua := luaInit
		if len(shownLua) == 0 {
			shownLua = []string{"<lua-library>"}
		}
		fmt.Print(packetScript(shown, shownLua, cfg.Strategy))
		fmt.Println()
		if engine == "" {
			fmt.Println("# note: the bundled packet engine was not found; build it inside upstream/ or set NULLDPI_ENGINE")
		}
		if len(luaInit) == 0 {
			fmt.Println("# note: no Lua library found; set NULLDPI_LUA_INIT to a comma-separated list of scripts")
		}
		return nil
	}

	if os.Geteuid() != 0 {
		return errors.New("packet mode requires root: re-run with sudo (proxy mode needs no root)")
	}
	if engine == "" {
		return errors.New("packet engine not found; build the bundled engine inside upstream/ (needs libnetfilter-queue-dev, libmnl-dev, libluajit-5.1-dev or lua5.1 dev), or set NULLDPI_ENGINE")
	}
	if len(luaInit) == 0 {
		return errors.New("Lua library not found; run from the project directory or set NULLDPI_LUA_INIT")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("nftables (nft) is required for packet mode; install the nftables package")
	}
	if pid, running := isAlive(); running {
		return fmt.Errorf("already running (pid %d); use \"restart\" or \"stop\"", pid)
	}

	if err := saveConfig(cfg); err != nil {
		return err
	}

	// conntrack tuning (non-fatal)
	_ = exec.Command("sysctl", "-w", "net.netfilter.nf_conntrack_tcp_be_liberal=1").Run()

	if out, err := runNft(nftRules()); err != nil {
		return fmt.Errorf("cannot install nftables rules: %v\n%s", err, out)
	}

	logFile, err := os.OpenFile(mustStateFile("engine.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := exec.Command(engine, packetArgs(luaInit, cfg.Strategy)...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = detachSysProcAttr()
	if err := cmd.Start(); err != nil {
		_ = exec.Command("nft", "delete", "table", "inet", nftTable).Run()
		return err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	if err := os.WriteFile(pidPath(), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		return err
	}

	time.Sleep(400 * time.Millisecond)
	if !processAlive(pid) {
		_ = exec.Command("nft", "delete", "table", "inet", nftTable).Run()
		_ = os.Remove(pidPath())
		return fmt.Errorf("packet engine exited immediately; see %s", mustStateFile("engine.log"))
	}

	fmt.Printf("started: packet engine (pid %d) + nftables table inet %s\n", pid, nftTable)
	fmt.Println("packet mode is machine-wide; all TCP 80/443 and UDP 443 flows pass through NFQUEUE.")
	fmt.Println("stop with: sudo nulldpi stop")
	return nil
}

func stopPacket() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("packet mode is only supported on Linux")
	}
	pid, ok := readPID()
	if ok && processAlive(pid) {
		if err := terminateProcess(pid); err != nil {
			return fmt.Errorf("cannot stop packet engine (pid %d): %w (try sudo)", pid, err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && processAlive(pid) {
			time.Sleep(100 * time.Millisecond)
		}
		if processAlive(pid) {
			killProcess(pid)
		}
	}
	_ = os.Remove(pidPath())

	if out, err := exec.Command("nft", "delete", "table", "inet", nftTable).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "No such file") && !strings.Contains(msg, "does not exist") {
			return fmt.Errorf("engine stopped, but removing nftables rules failed: %v %s", err, msg)
		}
	}
	fmt.Println("packet mode stopped, nftables rules removed")
	return nil
}

func runNft(rules string) (string, error) {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func mustStateFile(name string) string {
	p, err := stateFile(name)
	if err != nil {
		return filepath.Join(os.TempDir(), name)
	}
	return p
}
