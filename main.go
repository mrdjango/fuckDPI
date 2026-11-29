package main

import (
	"fmt"
	"os"
)

const version = "0.3.0"

func usage() {
	fmt.Fprintf(os.Stderr, `nulldpi %s - local DPI-bypass proxy for Linux (no root by default)

Usage:
  nulldpi <command> [options]

Commands:
  start      Start the local HTTP + SOCKS5 proxy (default), or with --mode
             packet, the packet engine
  stop       Stop the running instance
  restart    Restart with the saved configuration
  status     Show running state and client setup hints
  test       Test connectivity to blocked sites through the proxy
  auto       Try strategies and save the first one that works for all targets
  learn      Remember the best strategy per site
  strategies List built-in strategies

Common options:
  --bind ADDRESS   Proxy listen address (default 127.0.0.1)
  --port N         Local HTTP proxy port (default 8844)
  --socks-port N   Local SOCKS5 proxy port (default 8845)
  --socks-auth U:P Require username/password on the SOCKS5 listener
  --http-mod M     Plain-HTTP tweaks: dcsmix
  --fake-ttl N     TTL of the fake packet (root only, default 4)
  --fake-md5       Add the TCP MD5 signature to fake packets (root only)
  --fake-sni NAME  SNI used inside fake packets (root only)
  --strategy S     Strategy name (see "strategies"; default none)
  --mode M         proxy (default, no root) | packet (advanced, root)
  --hosts MAP      Host overrides: host=ip,ip;other=ip
  --doh URLS       Comma-separated DoH endpoints
  --timeout SEC    Per-request timeout (default 10)
  --dry-run        packet mode: print the nft/engine commands only

Examples:
  nulldpi start
  nulldpi test
  nulldpi auto
  nulldpi test --domains all
  nulldpi learn --domains all
  nulldpi start --socks-auth me:secret
  nulldpi start --strategy 'tlsrec:-1+sni_end/disorder:+sni'
  sudo nulldpi start --strategy 'fake/tlsrec:-1+sni_end' --fake-ttl 4
  nulldpi start --mode packet --dry-run
  nulldpi start --mode packet     # requires root

Client setup (per application, or shell-wide):
  export https_proxy=http://127.0.0.1:8844
  export http_proxy=http://127.0.0.1:8844
  export ALL_PROXY=socks5://127.0.0.1:8845

Both listeners share the same userspace desync engine and need no root.
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "start":
		err = cmdStart(args)
	case "stop":
		err = cmdStop(args)
	case "restart":
		err = cmdRestart(args)
	case "status":
		err = cmdStatus(args)
	case "test":
		err = cmdTest(args)
	case "auto":
		err = cmdAuto(args)
	case "learn":
		err = cmdLearn(args)
	case "strategies":
		printStrategies()
	case "serve":
		// internal: detached proxy process
		err = cmdServe(args)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func printStrategies() {
	fmt.Print(`Built-in proxy strategies (no root):

  sni-split[:delay_ms]   Split the ClientHello in the middle of the SNI.
  split:<pos>[:delay]    Split at a position: an absolute byte offset, or an
                         anchor such as +sni, +sni_end, +host, +mid, +end,
                         optionally offset (e.g. 3+sni, -1+sni_end).
                         Comma-separated positions split several times.
  tlsrec:<pos>[:delay]   Re-frame the ClientHello as two TLS records, cut at
                         pos (default sni middle).
  disorder:<pos>[:delay] Send the first piece with TTL=1 so only the DPI
                         sees it; the kernel retransmits it after the rest.
  oob:<pos>[:delay]      Send one urgent byte at the split with MSG_OOB.
  chunk:<size>[:delay]   Split the payload into fixed-size segments.
  fake[:delay]           Send a decoy ClientHello first (raw packet, root or
                         CAP_NET_RAW only). Combine with other steps.
  tlsminor:<ver>         Rewrite the TLS record minor version.
  first-byte             Split after the first byte.
  none                   No desync (only the DoH resolver is active)

  Steps chain with "/", e.g. 'tlsrec:-1+sni_end/disorder:+sni'.

Notes:
  * Every strategy except "fake" runs in user space with no privileges.
  * "fake" builds a decoy on a raw socket and is enabled automatically when
    the process runs as root or has CAP_NET_RAW; otherwise it is refused
    before the proxy starts (and auto/learn skip it).
  * Learned per-host strategies are applied automatically (see "learn").
  * --fake-ttl / --fake-md5 / --fake-sni tune the decoy (root only).
`)
}
