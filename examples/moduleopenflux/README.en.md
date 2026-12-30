# moduleopenflux — OpenFlux Module for AntiNet (TCP Tunnel)

[Русский](README.md) | **English**

> Client-side port of [OpenFlux](https://github.com/p1neappleXpress/OpenFlux) (GPL-3.0) packaged
> as an AntiNet companion module. Module contract lives in `MODULE_API.md` in the parent AntiNet
> repository; build instructions and workspace layout live in [the root README](../../README.en.md).

Traffic leaves not over a custom network protocol, but **inside messages of a supported service**:
a call, conference, document, or board. You still need **your own OpenFlux exit node** on the far
side — this module implements the client side only.

```text
sing-box → SOCKS5 → gVisor netstack → raw IPv4 packets → transport → exit-node
```

## Links

```text
openflux://import?data=<unpadded base64url-JSON>                              — openflux-server fork
openflux://<mailru|mts|telemost|cupsonline|ktalk|dion|script|bitrix|pruffme|bitrix-call>?url=<address>[&key=<key token>&e2e=1][#Name]
```

One URI scheme (`openflux`), with transport in the host segment. For classic links, transport is
required (empty or unknown names error explicitly). For `import` links without `transport`, the live
default `dion` is used. `url` holds the document, board, room link, or room list expected by that
transport.

`ktalk` and `dion` are compiled as built-in Go transports (batched codec; E2E is unsupported for
them). `bitrix`, `pruffme`, and `bitrix-call` are script transports: the helper fetches the signed
package from `openflux-transports`, verifies the project signature (including key rotation), and runs
it inside `goja`. Embedded node packages under `nodeagent/scriptpkgs` are `bitrix` 1.1.4, `pruffme`
1.3.2, and `bitrix-call` 1.5.4.

The `import` form matches deep links issued by
[openflux-server](https://github.com/wlruscfd/openflux-server)'s controlplane and Android app
(`{"name","mode":"key","control_url","key_token","doc_url","transport"}`). `doc_url`/`transport` are
read directly from the link without calling `control_url` (`decodeImportLink` in `main.go`). If a
key uses `e2e_encryption`, the helper applies the same token-keyed wrapper (`buildTransport` in
`main.go`).

## Layout

| Path | Ownership |
| --- | --- |
| [`module.json`](module.json) | Descriptor: `openflux` scheme, `socks5`+`dnsResolver`, `handoverMode: signal` + `hostEvents: [handover, netlost, netback, stall, dns]`, `pingTimeoutSec: 60`, settings (`dialTimeoutSec`, `keepAliveSec`, `debugLog`) |
| `native/openflux/cmd/helper/main.go`, `scriptfetch.go` | **Module-owned files:** URI parsing, `realMain`, `moduleCall`, SOCKS5 over tunnel, protected DNS resolver, signed script-package fetcher |
| `native/openflux/transport/`, `network/`, `utils/`, `nodetunnel/` | **Verbatim copies of [openflux-server](https://github.com/wlruscfd/openflux-server)** public slice (`diff --strip-trailing-cr`) |
| `native/openflux/nodeagent/scriptpkgs/` | Embedded signed packages: `bitrix` 1.1.4, `pruffme` 1.3.2, `bitrix-call` 1.5.4 |
| `dist/` | Built helper artifacts (gitignored) |

Zero platform `#ifdef`/build tags live inside the module itself: `shared/{entry,hostproto,lifecycle,protect,offtun,socks5,dns}` are injected by `build.py` before build/test and removed afterwards.

## Upstream source and local deltas

Sourced from public [openflux-server](https://github.com/wlruscfd/openflux-server) (`r3/public-wave-a`, `d031a60d0866f448e31ce7b71fe919746d79ee3a`). Vendored files are copied byte-for-byte with original comments; module logic stays in `cmd/helper/`. Only four paths intentionally diverge:

- `cmd/helper/{main.go,scriptfetch.go,link_test.go}`: module entry, `transport.SetProtector(...)`, and host-supplied DNS resolver (`net.DefaultResolver` override so helper traffic avoids the VPN TUN loop).
- `native/openflux/transport/cupsonline/cupsonline.go`: subject/dial-hint + `transport.ReportDial` on room errors.
- `native/openflux/transport/protect.go`: `netbind.Wrap` around protected dialer.
- `native/openflux/nodetunnel/rawsocket_linux.go` & `native/openflux/transport/phpbox/phpbox/`: privacy log trim and module phpbox client.

## Build

```bash
python build.py --os android --module openflux --abis arm64-v8a   # .so (c-shared)
python build.py --os linux   --module openflux                    # desktop binary
python build.py --os all     --module openflux -y                 # all targets
```

`-ldflags=-checklinkname=0` is configured in `module.json` (`build.ldflags`) and passed automatically.

## Known limitations

- **TCP-only:** UDP/QUIC forwarding is unsupported, so UDP protocols (hysteria2, tuic, wireguard) cannot be layered over OpenFlux here.
- **Requires your own exit node:** no public servers are built in.
- **`signal` handover:** network changes (`handover`, `netback`, `stall`) trigger `ForceReconnect` inside the helper without restarting the process or SOCKS5 listener.
