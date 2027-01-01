// wg-tcp-bridge runs on the WireGuard hub host: it accepts the framed
// TCP stream (delivered by a wstunnel server restricted to this address)
// and relays datagrams to the local WireGuard UDP endpoint, and back.
// Framing: 2-byte big-endian length + datagram. Authentication and
// encryption are WireGuard's; this only changes the transport shape.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
)

func writeFrame(w io.Writer, pkt []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

func handle(tcp net.Conn, wgAddr string) {
	defer tcp.Close()
	udp, err := net.Dial("udp", wgAddr)
	if err != nil {
		log.Printf("dial %s: %v", wgAddr, err)
		return
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := udp.Read(buf)
			if err != nil {
				tcp.Close()
				return
			}
			if err := writeFrame(tcp, buf[:n]); err != nil {
				return
			}
		}
	}()
	r := bufio.NewReader(tcp)
	buf := make([]byte, 65535)
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return
		}
		if _, err := udp.Write(buf[:n]); err != nil {
			return
		}
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:51821", "framed TCP listen address")
	wg := flag.String("wg", "127.0.0.1:51820", "WireGuard UDP endpoint")
	flag.Parse()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("wg-tcp-bridge %s -> udp %s", *listen, *wg)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handle(c, *wg)
	}
}
