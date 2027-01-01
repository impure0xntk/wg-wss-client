// wg-wss-client: userspace WireGuard (netstack, no TUN) whose datagrams are
// carried over a length-framed TCP stream. In production that TCP stream is a
// local wstunnel client forwarding to wss://<hub>:443, where a matching
// TCP->UDP bridge hands datagrams to the hub's wg0 (UDP 51820).
// Inner traffic is exposed as a local SOCKS5 proxy; name resolution goes
// through the tunnel to the DNS servers from the WireGuard config.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ---- framed TCP bind -------------------------------------------------------

type tcpEndpoint struct{ s string }

func (e tcpEndpoint) ClearSrc()           {}
func (e tcpEndpoint) SrcToString() string { return "" }
func (e tcpEndpoint) DstToString() string { return e.s }
func (e tcpEndpoint) DstToBytes() []byte  { return []byte(e.s) }
func (e tcpEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e tcpEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// tcpBind carries WireGuard datagrams over one TCP connection using
// 2-byte big-endian length framing (same framing as the hub-side bridge).
type tcpBind struct {
	addr string
	mu   sync.Mutex
	wmu  sync.Mutex // serializes frame writes; held without mu
	c    net.Conn
	r    *bufio.Reader
	pkts chan []byte
	once sync.Once
	gen  chan struct{}
}

func (b *tcpBind) dialLocked() error {
	if b.c != nil {
		return nil
	}
	c, err := net.DialTimeout("tcp", b.addr, 15*time.Second)
	if err != nil {
		return err
	}
	b.c, b.r = c, bufio.NewReader(c)
	return nil
}

// resetIf closes c only if it is still the current connection. A reader
// or writer that failed on an old connection must not tear down a newer
// connection another goroutine has already dialed in its place.
func (b *tcpBind) resetIf(c net.Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == c {
		b.c.Close()
		b.c, b.r = nil, nil
	}
}

func writeFrame(w io.Writer, pkt []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

func readFrame(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(buf) {
		return 0, fmt.Errorf("frame too large: %d", n)
	}
	_, err := io.ReadFull(r, buf[:n])
	return n, err
}

// reader is the single goroutine reading framed datagrams; Open may be
// called repeatedly by the device, so it must not spawn competing readers.
func (b *tcpBind) reader() {
	buf := make([]byte, 65535)
	for {
		b.mu.Lock()
		err := b.dialLocked()
		c, r := b.c, b.r
		b.mu.Unlock()
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		n, err := readFrame(r, buf)
		if err != nil {
			b.resetIf(c)
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		b.pkts <- pkt
	}
}

func (b *tcpBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.once.Do(func() {
		b.pkts = make(chan []byte, 64)
		go b.reader()
	})
	b.mu.Lock()
	b.gen = make(chan struct{})
	gen := b.gen
	b.mu.Unlock()
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var pkt []byte
		select {
		case pkt = <-b.pkts:
		case <-gen:
			return 0, net.ErrClosed
		}
		sizes[0] = copy(bufs[0], pkt)
		eps[0] = tcpEndpoint{s: b.addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *tcpBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		close(b.gen)
		b.gen = nil
	}
	return nil
}
func (b *tcpBind) SetMark(uint32) error { return nil }
func (b *tcpBind) BatchSize() int       { return 1 }

func (b *tcpBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	// wmu serializes writers so frames never interleave; mu is released
	// before writing so a stalled stream cannot block the reader's
	// reconnect path. The write deadline bounds that stall.
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.mu.Lock()
	err := b.dialLocked()
	c := b.c
	b.mu.Unlock()
	if err != nil {
		return err
	}
	c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for _, pkt := range bufs {
		if err := writeFrame(c, pkt); err != nil {
			b.resetIf(c)
			return err
		}
	}
	return nil
}

func (b *tcpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return tcpEndpoint{s: s}, nil
}

// ---- config ----------------------------------------------------------------

// config mirrors a wg-quick configuration file. The WireGuard settings
// are respected as-is; only the outer transport differs (framed TCP,
// normally a local wstunnel client, instead of UDP to the endpoint).
type config struct {
	PrivateKey    string
	Addresses     []netip.Addr
	DNSServers    []netip.Addr
	SearchDomain  []string
	MTU           int
	PeerPublicKey string
	PresharedKey  string
	AllowedIPs    []string
	Endpoint      string // original UDP endpoint; informational only
	Keepalive     int
}

func loadConfig(path string) (*config, error) {
	cfg := &config{MTU: 1420}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad config line: %q", line)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch section + "." + k {
		case "interface.privatekey":
			cfg.PrivateKey = v
		case "interface.address":
			for _, a := range strings.Split(v, ",") {
				a = strings.TrimSpace(a)
				if p, err := netip.ParsePrefix(a); err == nil {
					cfg.Addresses = append(cfg.Addresses, p.Addr())
				} else if addr, err := netip.ParseAddr(a); err == nil {
					cfg.Addresses = append(cfg.Addresses, addr)
				} else {
					return nil, fmt.Errorf("bad Address: %s", a)
				}
			}
		case "interface.dns":
			for _, d := range strings.Split(v, ",") {
				d = strings.TrimSpace(d)
				if addr, err := netip.ParseAddr(d); err == nil {
					cfg.DNSServers = append(cfg.DNSServers, addr)
				} else {
					cfg.SearchDomain = append(cfg.SearchDomain, d)
				}
			}
		case "interface.mtu":
			if cfg.MTU, err = strconv.Atoi(v); err != nil {
				return nil, err
			}
		case "peer.publickey":
			cfg.PeerPublicKey = v
		case "peer.presharedkey":
			cfg.PresharedKey = v
		case "peer.allowedips":
			for _, a := range strings.Split(v, ",") {
				cfg.AllowedIPs = append(cfg.AllowedIPs, strings.TrimSpace(a))
			}
		case "peer.endpoint":
			cfg.Endpoint = v
		case "peer.persistentkeepalive":
			if cfg.Keepalive, err = strconv.Atoi(v); err != nil {
				return nil, err
			}
		default:
			// Ignore wg-quick hooks and other keys (PostUp, Table, ...):
			// there is no TUN interface or routing table to apply them to.
			log.Printf("config: ignoring %s.%s", section, k)
		}
	}
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" || len(cfg.Addresses) == 0 || len(cfg.AllowedIPs) == 0 {
		return nil, fmt.Errorf("config must set PrivateKey, Address, PublicKey and AllowedIPs")
	}
	return cfg, nil
}

func keyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid WireGuard key")
	}
	return hex.EncodeToString(raw), nil
}

// Destination restriction for the proxy: only addresses inside the
// WireGuard AllowedIPs, and only these ports when set.
var (
	allowPrefixes []netip.Prefix
	allowPorts    map[int]bool
)

func destAllowed(ip netip.Addr, port int) bool {
	if len(allowPorts) > 0 && !allowPorts[port] {
		return false
	}
	for _, p := range allowPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false // fail closed: no parsed AllowedIPs means no destinations
}

// parseAllowPrefixes parses AllowedIPs entries for the proxy restriction.
// A bare address means a host route; anything else unparsable is an error
// rather than silently widening or narrowing the restriction.
func parseAllowPrefixes(allowed []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, a := range allowed {
		if p, err := netip.ParsePrefix(a); err == nil {
			prefixes = append(prefixes, p.Masked())
		} else if addr, err := netip.ParseAddr(a); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		} else {
			return nil, fmt.Errorf("bad AllowedIPs entry: %s", a)
		}
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("AllowedIPs must not be empty")
	}
	return prefixes, nil
}

// chooseTarget picks the first resolved address the proxy may dial, so a
// name answering with an out-of-AllowedIPs address first (e.g. an AAAA
// record ahead of the tunnel's A record) does not break the connection.
func chooseTarget(addrs []string, port int) (string, bool) {
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && destAllowed(ip, port) {
			return a, true
		}
	}
	return "", false
}

// ---- SOCKS5 / HTTP CONNECT ----------------------------------------------------------------

func serveSOCKS(ln net.Listener, tnet *netstack.Net) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleProxy(c, tnet)
	}
}

func handleProxy(c net.Conn, tnet *netstack.Net) {
	defer c.Close()
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 5 {
		handleHTTPConnect(c, br, tnet)
		return
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(br, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	if _, err := io.ReadFull(br, buf[:int(buf[1])]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(br, buf[:4]); err != nil || buf[1] != 1 { // CONNECT only
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if _, err := io.ReadFull(br, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 3:
		if _, err := io.ReadFull(br, buf[:1]); err != nil {
			return
		}
		n := int(buf[0])
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return
		}
		host = string(buf[:n])
	case 4:
		if _, err := io.ReadFull(br, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(br, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])

	// Resolve inside the tunnel (config DNS) when given a name.
	target := host
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		addrs, err := tnet.LookupContextHost(ctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			log.Printf("socks: resolve %s: %v", host, err)
			c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		chosen, ok := chooseTarget(addrs, int(port))
		if !ok {
			log.Printf("proxy: denied %s (%v):%d", host, addrs, port)
			c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		target = chosen
	}
	if ip, err := netip.ParseAddr(target); err != nil || !destAllowed(ip, int(port)) {
		log.Printf("proxy: denied %s:%d", target, port)
		c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := tnet.Dial("tcp", net.JoinHostPort(target, strconv.Itoa(int(port))))
	if err != nil {
		log.Printf("socks: dial %s:%d: %v", target, port, err)
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, br)
	io.Copy(c, up)
}

func handleHTTPConnect(c net.Conn, br *bufio.Reader, tnet *netstack.Net) {
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 2 || parts[0] != "CONNECT" {
		c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
		return
	}
	for { // drain headers
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	host, portStr, err := net.SplitHostPort(parts[1])
	if err != nil {
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	port, _ := strconv.Atoi(portStr)
	target := host
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		addrs, err := tnet.LookupContextHost(ctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		chosen, ok := chooseTarget(addrs, port)
		if !ok {
			c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			return
		}
		target = chosen
	}
	if ip, err := netip.ParseAddr(target); err != nil || !destAllowed(ip, port) {
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		return
	}
	up, err := tnet.Dial("tcp", net.JoinHostPort(target, portStr))
	if err != nil {
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()
	c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go io.Copy(up, br)
	io.Copy(c, up)
}

// ---- main ------------------------------------------------------------------

func run(cfg *config, bridgeAddr, socksAddr, allowPortsFlag string) error {
	prefixes, err := parseAllowPrefixes(cfg.AllowedIPs)
	if err != nil {
		return err
	}
	allowPrefixes = prefixes
	if allowPortsFlag != "" {
		allowPorts = map[int]bool{}
		for _, p := range strings.Split(allowPortsFlag, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil {
				return err
			}
			allowPorts[n] = true
		}
	}
	privHex, err := keyHex(cfg.PrivateKey)
	if err != nil {
		return err
	}
	peerHex, err := keyHex(cfg.PeerPublicKey)
	if err != nil {
		return err
	}
	tunDev, tnet, err := netstack.CreateNetTUN(cfg.Addresses, cfg.DNSServers, cfg.MTU)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tunDev, &tcpBind{addr: bridgeAddr},
		device.NewLogger(device.LogLevelError, "wg: "))
	var ipc strings.Builder
	fmt.Fprintf(&ipc, "private_key=%s\nlisten_port=51821\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\n",
		privHex, peerHex, bridgeAddr, cfg.Keepalive)
	if cfg.PresharedKey != "" {
		pskHex, err := keyHex(cfg.PresharedKey)
		if err != nil {
			return err
		}
		fmt.Fprintf(&ipc, "preshared_key=%s\n", pskHex)
	}
	for _, a := range cfg.AllowedIPs {
		fmt.Fprintf(&ipc, "allowed_ip=%s\n", a)
	}
	if err := dev.IpcSet(ipc.String()); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		return err
	}
	log.Printf("wg-wss-client up: addresses %v dns %v bridge %s socks %s (wg endpoint %s via wss)",
		cfg.Addresses, cfg.DNSServers, bridgeAddr, socksAddr, cfg.Endpoint)
	serveSOCKS(ln, tnet)
	return errors.New("socks listener closed")
}

func main() {
	cfgPath := flag.String("config", "wg0.conf", "wg-quick style config file")
	bridge := flag.String("bridge", "127.0.0.1:51821",
		"framed-TCP bridge address (local wstunnel client listener)")
	socks := flag.String("socks", "127.0.0.1:1080", "SOCKS5/HTTP CONNECT listen address")
	ports := flag.String("allow-ports", "", "comma-separated destination ports to allow (default: all)")
	flag.Parse()
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(run(cfg, *bridge, *socks, *ports))
}
