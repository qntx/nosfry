# Operator guides

There are two editions, both built on one protocol core (`nosfry-core`) and checked by one black-box conformance suite: the native `nosfry` binary is the production edition for Linux and macOS servers, while `nosfry-worker` is the preview Cloudflare Workers edition.

| Guide                                  | What it covers                                                                                                                                                             |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [quick-start.md](quick-start.md)       | A minimal first run with the container image or a release binary.                                                                                                          |
| [supported-nips.md](supported-nips.md) | The supported-NIP matrix and the configuration conditions under which each NIP is advertised.                                                                              |
| [install.md](install.md)               | Release binaries and their glibc floor, verifying checksums and attestations, the container image, building from source, the first start.                                  |
| [configuration.md](configuration.md)   | Every configuration key with its default and reload behaviour, a minimal public configuration, and the behaviour behind the keys.                                          |
| [deployment.md](deployment.md)         | A production checklist, the hardened systemd unit, open-file limits, nginx with TLS, rate limiting and the client address, containers, monitoring and alerts, a full disk. |
| [administration.md](administration.md) | The `export`, `import`, `scan`, `delete` and `compact` commands, the NIP-86 management API, backup and restore, upgrading between versions, retention.                     |
| [sync.md](sync.md)                     | `nosfry sync`: mirroring, backfilling and two-way sync with another relay over NIP-77, exit codes, limits, authentication, URL rules.                                      |
| [security.md](security.md)             | Trust boundaries, every enforced bound, the known gaps, a recommended public profile.                                                                                      |
| [tor.md](tor.md)                       | Serving the relay as an onion service with C tor, and the limits of that setup.                                                                                            |
| [iroh.md](iroh.md)                     | Reaching a relay without a public IP over iroh: the listener, `nosfry connect` for clients, sync between NATed relays, privacy, self-hosted iroh relays.                   |
| [workers.md](workers.md)               | The Cloudflare Workers edition (preview): build, configure, run locally, deploy.                                                                                           |
| [test-relay.md](test-relay.md)         | A pinned, seeded, resettable relay for client integration tests and CI.                                                                                                    |
| [marmot.md](marmot.md)                 | Running a Marmot (MDK / White Noise) relay: the shipped profile, the Workers translation, privacy, members-only variants, verification.                                    |
| [blossom.md](blossom.md)               | The Blossom media server: enabling it, the separate origin, a reverse proxy, upload policy and tokens, quotas, durability, `nosfry blob`, backup.                          |

The files these guides refer to are in [`contrib/`](../contrib):
`contrib/systemd/nosfry.service`, `contrib/nginx/nosfry.conf`,
`contrib/marmot/nosfry.toml` and
`contrib/test-relay/nosfry-test-relay.sh`.
