# OpenFlux AntiNet Module

[Русский](README.md) | **English**

External [OpenFlux](https://github.com/wlruscfd/openflux-server) client protocol module for the AntiNet module system. Builds the Android shared helper (`libopenfluxhelper.so`, `-buildmode=c-shared` via Android NDK) and desktop helper binaries (`Windows`, `Linux`, `macOS`).

## Place in OpenFlux

- Vendors a public package subset of [openflux-server](https://github.com/wlruscfd/openflux-server) under `examples/moduleopenflux/native/openflux/` and project-signed packages (`bitrix` 1.1.4, `pruffme` 1.3.2, `bitrix-call` 1.5.4) from [openflux-transports](https://github.com/wlruscfd/openflux-transports).
- Auto-update manifest for AntiNet lives at [`antinet-module.json`](antinet-module.json) (`1.6.2`, release `v1.6.2`).
- Link formats (`openflux://`), supported transports (default `dion`), and local divergence notes live in [the `openflux` module README](examples/moduleopenflux/README.en.md).

## Quick start and build

Requires Go matching the module's `go.mod` and (for Android) Android NDK:

```bash
# Inspect host toolchain (Go / NDK / C compiler)
python build.py --doctor

# Build Android (arm64-v8a) and Linux desktop helpers
python build.py --os android --module openflux --abis arm64-v8a
python build.py --os linux --module openflux

# Build all targets and package release bundles
python build.py --os all --module openflux -y
python build.py --module openflux --bundle
```

## Verification and core upgrades

```bash
# Run helper Go tests with injected shared/* canons
python build.py --module openflux --test

# From sibling ../openflux-transports: verify embedded signed .flux packages
python ../openflux-transports/tools/check.py --antinet .

# Three-way merge a newer openflux-server revision (read UPGRADE.md first!)
python build.py --module openflux --bump <git-ref>
```

Read [UPGRADE.md](UPGRADE.md) (Russian) before running `--bump` so module-only files and minimal local patches are kept cleanly across merges.

## Layout

| Path | Purpose |
| --- | --- |
| `build.py` | Unified builder, `--doctor`, `--test`, `--bundle`, `--bump`, and `--package` |
| `examples/moduleopenflux/` | `openflux` module sources, [`module.json`](examples/moduleopenflux/module.json), vendored `native/openflux/`, `dist/`, `dist-release/` |
| `shared/` | AntiNet Go canons (`offtun`, `protect`, `lifecycle`, `hostproto`, `entry`, `socks5`, `dns`) injected during builds |
| `tools/build-module.py` | Low-level Android NDK `.so` cross-compiler helper |
| `antinet-module.json`, `antinet-module.example.json` | Production and template AntiNet auto-update manifests |
| `UPGRADE.md` | Upstream three-way merge upgrade procedure (Russian) |

## Known limitations

- **TCP-only:** UDP/QUIC forwarding is disabled (`socks5Udp: false`), so UDP protocols cannot be chained over this module.
- **Client-only:** requires your own `openflux-server` exit node or compatible carrier endpoint.
- Parent AntiNet contract docs (`MODULE_API.md`, `PORTING.md`) referenced by `build.py --package` belong to the upstream AntiNet `module_system/` repo and are not shipped in this standalone repository.

## License

The `openflux` module is licensed under GNU General Public License v3.0 or later ([LICENSE](examples/moduleopenflux/LICENSE), [NOTICE](examples/moduleopenflux/NOTICE)); `build.py` and `tools/build-module.py` carry SPDX `MIT`.
