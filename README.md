proot
=====

This is a copy of [the PRoot project](https://github.com/proot-me/PRoot/) with patches applied to work better under [Termux](https://termux.com).

This fork is the one used by [Kyanite Android](https://github.com/StringManolo/KyaniteAndroid). On top of the Termux patches it adds a network firewall extension. See [Firewall](#firewall).

## Firewall

```sh
proot --firewall=/path/to/fw.sock -r ROOTFS ...
```

Before a program connects to, or sends a datagram to, an IPv4 or IPv6 address, PRoot sends one line describing the attempt to the program listening on the unix socket, and waits for its answer:

| Answer | Effect |
|---|---|
| `A` | Allow |
| `D` | Deny: the syscall fails with `ECONNREFUSED` |
| `R <seq> <ip> <port>` | Allow, but connect to that address instead (used for DNS and proxying; only `connect()` and `sendto()`) |

* **Fail closed:** with no listener, or with any other answer, the attempt is denied.
* **Synchronous:** while an answer is pending, every traced program is paused.
* For redirected traffic, programs still see the original address (`getpeername`, and the source of DNS replies).
* Only `AF_INET` and `AF_INET6` destinations are reported.

The full wire protocol is documented at the top of [src/extension/firewall/firewall.c](src/extension/firewall/firewall.c).

To try it by hand, run the interactive listener in one terminal and PRoot in another:

```sh
python3 fw-listener.py /path/to/fw.sock
proot --firewall=/path/to/fw.sock -r ROOTFS
```

### kyanite-firewall

[tools/kyanite-firewall.c](tools/kyanite-firewall.c) is the command that Kyanite Android offers inside an environment to read the connection log and manage the rules. It only forwards its arguments to the app, which implements every command, over `/run/kyanite-firewall.sock` (`KYANITE_FIREWALL_SOCK` overrides it).

## Builds and tests

[The build workflow](.github/workflows/build.yml) cross-compiles static Android binaries (API 24) for aarch64 and armv7 with the NDK. Pushing a `v*` tag publishes `proot-<arch>`, the loaders (`proot-loader-<arch>`, `proot-loader32-aarch64`), the client (`kyanite-fw-<arch>`) and `SHA256SUMS`.

The firewall extension and the client have tests that need only `gcc` and Python:

```sh
sh tests/firewall/run.sh
```
