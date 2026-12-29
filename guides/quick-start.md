# Quick start

With Docker, on any machine:

```bash
docker run -d --name nosfry -p 127.0.0.1:7777:7777 -v nosfry-data:/data ghcr.io/qntx/nosfry:latest
curl -H 'Accept: application/nostr+json' http://127.0.0.1:7777/
```

The relay now accepts WebSocket clients at `ws://127.0.0.1:7777`, and the
`curl` call prints its NIP-11 document. Stop it with `docker stop nosfry`; the
events stay in the `nosfry-data` volume.

With the release binary (Linux x86_64 or aarch64 with glibc 2.31 or newer, or
macOS on Apple silicon):

```bash
VERSION=0.4.0 TARGET=x86_64-unknown-linux-gnu
curl -fsSLO "https://github.com/qntx/nosfry/releases/download/v$VERSION/nosfry-$VERSION-$TARGET.tar.gz"
curl -fsSLO "https://github.com/qntx/nosfry/releases/download/v$VERSION/nosfry-$VERSION-$TARGET.tar.gz.sha256"
sha256sum -c "nosfry-$VERSION-$TARGET.tar.gz.sha256"
tar xzf "nosfry-$VERSION-$TARGET.tar.gz" && cd "nosfry-$VERSION-$TARGET"
cp nosfry.example.toml nosfry.toml
./nosfry relay
```

The Linux binaries of 0.3.0 and earlier need glibc 2.38 or newer and do not
start on Debian 12 or Ubuntu 22.04; use 0.4.0 or later. `cargo install nosfry
--locked` builds from source with Rust 1.99 or newer.

Before you open the relay to the internet, read
[deployment.md](deployment.md): put it behind a reverse proxy
with TLS and HTTP rate limiting, set `relay.service_url`, and size
`relay.max_connections` to the host's memory (unset, it is derived from the
open-file limit).
