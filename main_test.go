package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// listenerBind is the hub-side counterpart: accepts one framed TCP stream.
type listenerBind struct {
	ln   net.Listener
	mu   sync.Mutex
	c    net.Conn
	pkts chan []byte
	once sync.Once
	gen  chan struct{}
}

func (b *listenerBind) reader() {
	buf := make([]byte, 65535)
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		b.c = c
		b.mu.Unlock()
		r := bufio.NewReader(c)
		for {
			n, err := readFrame(r, buf)
			if err != nil {
				break
			}
			b.pkts <- append([]byte(nil), buf[:n]...)
		}
	}
}

func (b *listenerBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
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
		eps[0] = tcpEndpoint{s: "peer"}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, port, nil
}
func (b *listenerBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		close(b.gen)
		b.gen = nil
	}
	return nil
}
func (b *listenerBind) SetMark(uint32) error { return nil }
func (b *listenerBind) BatchSize() int       { return 1 }
func (b *listenerBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return tcpEndpoint{s: s}, nil
}
func (b *listenerBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return io.ErrClosedPipe
	}
	for _, pkt := range bufs {
		if err := writeFrame(b.c, pkt); err != nil {
			return err
		}
	}
	return nil
}

func genKey(t *testing.T) (priv, pub string) {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p)
}

func TestTunnelEchoAndDNS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvPriv, srvPub := genKey(t)
	cliPriv, cliPub := genKey(t)

	// Hub side: 10.99.0.1, echo TCP 18080, fake DNS UDP 53.
	srvTun, srvNet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.99.0.1")}, nil, 1312)
	if err != nil {
		t.Fatal(err)
	}
	srvDev := device.NewDevice(srvTun, &listenerBind{ln: ln},
		device.NewLogger(device.LogLevelError, "srv: "))
	srvPrivHex, _ := keyHex(srvPriv)
	cliPubHex, _ := keyHex(cliPub)
	if err := srvDev.IpcSet("private_key=" + srvPrivHex + "\nlisten_port=51820" +
		"\npublic_key=" + cliPubHex + "\nallowed_ip=10.99.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := srvDev.Up(); err != nil {
		t.Fatal(err)
	}
	defer srvDev.Close()

	echoLn, err := srvNet.ListenTCPAddrPort(netip.MustParseAddrPort("10.99.0.1:18080"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	dnsConn, err := srvNet.ListenUDPAddrPort(netip.MustParseAddrPort("10.99.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			// Find end of question section.
			i := 12
			for i < n && q[i] != 0 {
				i += int(q[i]) + 1
			}
			end := i + 5
			if end > n {
				continue
			}
			resp := append([]byte{}, q[:end]...)
			resp[2] |= 0x80 // QR
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 99, 0, 1)
			dnsConn.WriteTo(resp, addr)
		}
	}()

	// Client side, parsed from a wg-quick style config.
	cfgPath := writeTemp(t, "[Interface]\nPrivateKey = "+cliPriv+
		"\nAddress = 10.99.0.2/24\nDNS = 10.99.0.1\nMTU = 1312\n"+
		"[Peer]\nPublicKey = "+srvPub+"\nAllowedIPs = 10.99.0.0/24\n"+
		"Endpoint = hub.example.org:51820\nPersistentKeepalive = 5\n")
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	privHex, _ := keyHex(cfg.PrivateKey)
	peerHex, _ := keyHex(cfg.PeerPublicKey)
	cliTun, cliNet, err := netstack.CreateNetTUN(cfg.Addresses, cfg.DNSServers, cfg.MTU)
	if err != nil {
		t.Fatal(err)
	}
	cliDev := device.NewDevice(cliTun, &tcpBind{addr: ln.Addr().String()},
		device.NewLogger(device.LogLevelError, "cli: "))
	ipc := "private_key=" + privHex + "\nlisten_port=51821\npublic_key=" + peerHex +
		"\nendpoint=" + ln.Addr().String() + "\npersistent_keepalive_interval=5\n"
	for _, a := range cfg.AllowedIPs {
		ipc += "allowed_ip=" + a + "\n"
	}
	if err := cliDev.IpcSet(ipc); err != nil {
		t.Fatal(err)
	}
	if err := cliDev.Up(); err != nil {
		t.Fatal(err)
	}
	defer cliDev.Close()

	// TCP echo first (proves data path before DNS).
	{
		ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := cliNet.DialContext(ctx2, "tcp", "10.99.0.1:18080")
		cancel2()
		if err != nil {
			t.Fatal("echo dial", err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("early echo %q %v", buf, err)
		}
		c.Close()
	}

	// DNS via tunnel (config DNS).
	var addrs []string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		addrs, err = cliNet.LookupContextHost(ctx, "vpn-test.ntkinstance.dpdns.org")
		cancel()
		if err == nil && len(addrs) > 0 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil || len(addrs) == 0 || addrs[0] != "10.99.0.1" {
		t.Fatalf("DNS via tunnel: addrs=%v err=%v", addrs, err)
	}

	// TCP echo via tunnel, by resolved name path.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := cliNet.DialContext(ctx2, "tcp", "10.99.0.1:18080")
	cancel2()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

func writeTemp(t *testing.T, s string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}

func TestResetIfKeepsReplacementConn(t *testing.T) {
	oldClient, oldServer := net.Pipe()
	newClient, newServer := net.Pipe()
	defer oldServer.Close()
	defer newServer.Close()
	defer newClient.Close()
	b := &tcpBind{c: newClient}
	b.resetIf(oldClient) // failure on the old conn must not kill the new one
	if b.c != newClient {
		t.Fatal("resetIf closed the replacement connection")
	}
	b.resetIf(newClient)
	if b.c != nil {
		t.Fatal("resetIf did not clear the current connection")
	}
	oldClient.Close()
}

func TestParseAllowPrefixesFailClosed(t *testing.T) {
	prefixes, err := parseAllowPrefixes([]string{"10.99.0.1", "fd00::1", "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixes) != 3 || prefixes[0].Bits() != 32 || prefixes[1].Bits() != 128 {
		t.Fatalf("bare addresses must become host routes: %v", prefixes)
	}
	if _, err := parseAllowPrefixes([]string{"not-an-ip"}); err == nil {
		t.Fatal("unparsable AllowedIPs entry must be an error")
	}
	if _, err := parseAllowPrefixes(nil); err == nil {
		t.Fatal("empty AllowedIPs must be an error")
	}
}

func TestChooseTargetSkipsDisallowed(t *testing.T) {
	savedPrefixes, savedPorts := allowPrefixes, allowPorts
	defer func() { allowPrefixes, allowPorts = savedPrefixes, savedPorts }()
	allowPrefixes, _ = parseAllowPrefixes([]string{"10.99.0.1/32"})
	allowPorts = map[int]bool{443: true}
	got, ok := chooseTarget([]string{"2606:4700::6810:85e5", "10.99.0.1"}, 443)
	if !ok || got != "10.99.0.1" {
		t.Fatalf("chooseTarget = %q, %v", got, ok)
	}
	if _, ok := chooseTarget([]string{"10.99.0.1"}, 22); ok {
		t.Fatal("disallowed port must not be chosen")
	}
	allowPrefixes = nil
	if destAllowed(netip.MustParseAddr("10.99.0.1"), 443) {
		t.Fatal("destAllowed must fail closed with no prefixes")
	}
}
