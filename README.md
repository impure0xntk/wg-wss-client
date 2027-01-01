# wg-wss-client

Userspace WireGuard client for environments where TUN devices and raw
UDP are unavailable (for example the Muse VM). It reads an ordinary
wg-quick configuration file and respects it as-is — keys, addresses,
DNS servers, MTU, AllowedIPs, keepalive — and only changes the outer
transport: WireGuard datagrams are carried over a length-framed TCP
stream, normally a `wstunnel` WebSocket (`wss://...:443`) to the hub.

Inner traffic is exposed as a local SOCKS5 proxy. Name resolution uses
the DNS servers from the WireGuard config, queried inside the tunnel
(SOCKS5 clients must send names, i.e. remote DNS).

```
client host                                   hub host
wg-wss-client (netstack, SOCKS5 :1080)
  | framed TCP (2-byte length prefix)
wstunnel client -L tcp://127.0.0.1:51821:...
  | wss://<host>:443/<secret-path>
                                   wstunnel server --restrict-to 127.0.0.1:51821
                                     | framed TCP
                                   wg-tcp-bridge (this repo, cmd/)
                                     | UDP 127.0.0.1:51820
                                   WireGuard interface
```

Authentication and encryption are WireGuard's; the WebSocket is only
transport, so TLS termination by an egress proxy does not weaken it.

## Usage

```sh
# hub host
wg-tcp-bridge -listen 127.0.0.1:51821 -wg 127.0.0.1:51820
wstunnel server --restrict-to 127.0.0.1:51821 -r <secret-path> wss://0.0.0.0:443

# client host
wstunnel client -L tcp://127.0.0.1:51821:127.0.0.1:51821 \
    wss://<host>:443/<secret-path>
wg-wss-client -config wg0.conf -bridge 127.0.0.1:51821 -socks 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 http://<name-inside-tunnel>/
```

The config is a standard wg-quick file (`[Interface]` PrivateKey /
Address / DNS / MTU, `[Peer]` PublicKey / PresharedKey / AllowedIPs /
Endpoint / PersistentKeepalive). The Endpoint is informational: the
datagrams go to the bridge instead of UDP. wg-quick hooks (PostUp,
Table, ...) are ignored; there is no TUN interface or routing table.

## Development

```sh
go vet ./...
go test ./...   # in-process hub/client pair: handshake, TCP echo, DNS
go build .
go build ./cmd/wg-tcp-bridge
```
