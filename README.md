# ServerOk

**English** · [Русский](README.ru.md)

ServerOk runs VPS benchmarks and diagnostics in an SSH terminal. One executable opens the menu without network requests. External checks start when you run the corresponding tests.

[Audit checklist](CHECKLIST.md) · [Profiles](#profiles) · [Reading results](#reading-results)

## Profiles

This guide covers `main`. The installer and `go install …@latest` use the published version. If `serverok -h` does not list `-profile` yet, build a separate executable from the repository root.

```bash
go build -o ./serverok-dev ./cmd/serverok
./serverok-dev -profile quick -test cpu,memory,disk
```

This runs local workloads only. Omit `-test cpu,memory,disk` to include the network checks.

| Profile | CPU, memory and disk | Default network tests |
|---|---|---|
| `quick` | 0.5 s per CPU workload and mode, RAM buffers up to 64 MiB, one 128 MiB write | One nearby Ookla node, up to 128 MiB total, three latency targets, IP and ASN without RDAP |
| `standard` | 2.5 s, one 1 GiB write, sequential read and random 4 KiB writes | Three nodes, up to 1 GiB total, 11 latency targets, ports, network stack, RDAP, IP reputation and services |
| `full` | Three 1 GiB writes and additional random 4 KiB reads | Standard checks, 16 nodes and traceroutes. The speed test alone can transfer up to 18 GiB |

All profiles collect system information. `-test` selects specific tests, `-all` selects every test and `-domain` adds a domain lookup to a profile. Explicit `-cpu-time`, `-disk-size`, `-nodes` and `-traffic-limit` settings override profile defaults. `-trace-hops` enables tracing in the `network` test even for shorter profiles. Without a profile the defaults remain nine nodes and three disk writes.

```bash
serverok -profile quick
serverok -profile standard -nodes eu -traffic-limit 512M
serverok -profile full -test disk -disk-size 256M
serverok -profile quick -test cpu,memory,disk -ascii -share
```

## Quick start

Run it straight from GitHub — the script downloads the release binary for your
platform, verifies its SHA-256 and starts the menu:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerOk/main/scripts/install.sh)
```

**This does not install anything.** The binary is unpacked into a temporary
directory, run from there and deleted when it exits — including on Ctrl+C or an
error. Nothing is written to `PATH`, `/usr/local/bin` is not touched, and no
config files, services or background processes are left behind. The only files
that survive a run are the reports you asked for with `-json` / `-md`, written
to the current directory. Installing is a separate, explicit step (`--install`,
below).

Without a terminal or with `-quiet`, select tests explicitly with `-profile`, `-test` or `-all`. For the interactive menu use `ssh -t host serverok`. Exit codes are 0 for a completed run, 1 for an execution or export failure, 2 for invalid usage, 124 for a timeout and 130 for interruption. For example, to run all tests

```bash
curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerOk/main/scripts/install.sh | bash -s -- -all
```

Install it permanently:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Zagorsky17/ServerOk/main/scripts/install.sh) --install
serverok
```

With `--install` the binary is moved out of the temporary directory into
`/usr/local/bin` (with `sudo` if needed) and stays there. The script prints
`installed to …` and exits without running any test, so the first run afterwards
is yours to start.

The installer refuses to run a binary it could not verify against
`checksums.txt`. Use `--no-verify` to proceed if the checksum or verification tool is missing. A mismatch always stops installation. Use `--install=<dir>` to choose the target directory.

Or build it yourself:

```bash
go install github.com/Zagorsky17/ServerOk/cmd/serverok@latest
# or
git clone https://github.com/Zagorsky17/ServerOk && cd ServerOk && make build
```

### Running it after install

`--install` puts the binary on your `PATH` (`/usr/local/bin/serverok` by
default), so afterwards it's just:

```bash
serverok                 # interactive menu
serverok -all             # every test, no menu
serverok -test cpu,disk   # only the tests you name (see -list)
serverok -h                # all flags
```

If you built with `go install` instead, the binary lands in
`$(go env GOPATH)/bin/serverok` — make sure that directory is on your `PATH`.

### Uninstalling

Only needed if you installed it: a plain quick-start run leaves nothing to
remove. `serverok` is a single static binary with no config files, services or
background processes, so uninstalling means deleting one file.

**1. Find where it is.** This prints the path of every copy on your `PATH`:

```bash
which -a serverok
```

No output means nothing is installed and there is nothing to do.

**2. Delete it**, using the line that matches how you installed it:

| How it was installed | Default location | Remove with |
|---|---|---|
| `install.sh --install` | `/usr/local/bin/serverok` | `sudo rm /usr/local/bin/serverok` |
| `install.sh --install=<dir>` | `<dir>/serverok` | `rm <dir>/serverok` (prefix `sudo` if the directory is not yours) |
| `go install` | `$(go env GOPATH)/bin/serverok`, or `$GOBIN/serverok` if `GOBIN` is set | `rm "$(go env GOPATH)/bin/serverok"` |
| `git clone` + `make build` | `./serverok` inside the clone | `rm ./serverok` from the repository root |
| Local test build | `./serverok-dev` | `rm ./serverok-dev` from the repository root |

Check the path first. If `go env GOBIN` returns a directory, remove the `serverok` executable in that directory. Keep the source tree and any local changes.

**3. Check it is gone:**

```bash
hash -r              # forget the cached path in the current shell
which -a serverok    # no output = fully removed
```

**What is left behind.** Only the report files you asked for with `-json` /
`-md`, in whatever directory you ran it from — delete them by hand if you no
longer need them. The disk test removes its temporary file itself, even on
Ctrl+C. After `go install`, the downloaded sources also stay in Go's module
cache (`$(go env GOMODCACHE)`). It is shared with your other Go projects, so
leave it alone unless you mean to clear it for all of them
(`go clean -modcache`).

## The menu

Run `ssh -t host serverok` with your server address in place of `host`. Enter a profile name, a test number, a test ID or a comma-separated list. Both `a` and Enter select all tests. The menu returns after each run. Use `0` or `q` to exit.

```text
 Profiles: quick / standard / full
 Hardware
  1) System Information
  2) CPU Benchmark
  3) Memory Benchmark
  4) Disk I/O Speed
 Network and services
  5) Network Speedtest
  6) IP Location & Registration
  7) IP Reputation (DNSBL)
  8) Streaming & AI Service Unblock
  9) Messenger & Social Blocking
 10) Routing, Latency & Ports
 11) Domain WHOIS Lookup
  a) Run all tests     0) Quit
```

Item 11 accepts a domain name or URL. A blank answer skips the lookup. Supply `-domain example.com` for `-test whois`. The `-all` option skips WHOIS when no domain is given.

Set the font size and typeface in your SSH client. Choose a monospaced font. Use `-ascii` if the terminal displays missing glyphs. The report adapts to the window up to 120 columns. Use `-no-color` or `NO_COLOR=1` to disable color.

Use `-share` with an explicit run to print only numeric results with fixed labels. It cannot be combined with `-quiet`, `-json` or `-md`. Regular exports may include addresses, paths and contacts. Use separate regular files. ServerOk replaces each file atomically with owner-only permissions (`0600`).

## Test IDs

| No. | For `-test` | Results |
|---|---|---|
| 1 | `system` | Processor, storage, memory, OS, virtualization, IPv4 and IPv6 connectivity, provider and region |
| 2 | `cpu` | Single-thread and multi-thread throughput |
| 3 | `memory` | RAM bandwidth and random access latency |
| 4 | `disk` | Writes, reads and operation times for the selected profile |
| 5 | `speedtest` | Upload and download throughput, latency and variation |
| 6 | `ip` | Public IP, autonomous system number (ASN), provider and network registration |
| 7 | `blacklist` | IPv4 reputation across DNS blocklists |
| 8 | `unblock` | Netflix, YouTube Premium, Disney+, Prime Video, Spotify, ChatGPT, Claude, TikTok and Steam responses |
| 9 | `blocking` | Telegram, Instagram, YouTube, Discord and TikTok endpoint availability |
| 10 | `network` | Latency, outbound ports, network stack and routes for the selected profile |
| 11 | `whois` | Registrar, registration and expiry dates, contacts, statuses and DNS records for a domain |

## Flags

```
  -profile NAME        quick, standard, full
  -all                 run every test without showing the menu
  -test cpu,disk,ip    run specific tests (see -list)
  -list                list available tests
  -nodes nearest|fast|default|full|us|eu|asia|<ids>
                       speedtest node sets, combinable: -nodes eu,asia
                       (default: 9 worldwide nodes)
  -speed-method ookla|cloudflare
                       how to measure speed (default: ookla)
  -traffic-limit 512M  cap speed test payload across all nodes (at least 3 MiB per node)
  -disk-size 1G        size of the disk test file
  -disk-path DIR       where to run the disk test (default: working directory)
  -domain example.com  domain for the WHOIS lookup (asked in the menu otherwise)
  -cpu-time 2.5        seconds per CPU workload and mode
  -json report.json    write the report as JSON
  -md report.md        write the report as Markdown
  -ascii               use ASCII symbols
  -share               print a numeric summary only
  -no-color            disable ANSI colors
  -no-ipv6             skip IPv6 probes and explicit AAAA checks
  -quiet               no terminal output (use with -json/-md)
  -timeout 30m         time budget for one run
  -test-timeout 20m    per-test time limit
  -trace-hops 15       maximum traceroute hops
  -version
```

Examples:

```bash
serverok -all -nodes fast              # everything, quick speedtest
serverok -test speedtest -nodes eu     # speed to Europe only (us, asia too)
serverok -test speedtest -nodes us,asia          # two regions in one run
serverok -test speedtest -speed-method cloudflare  # nearest CDN edge, ~20 s
serverok -test ip,blacklist            # who owns this IP, and is it clean?
serverok -test blocking                # connectivity by protocol stage
serverok -test whois -domain example.com   # registration record + live DNS
serverok -all -quiet -json report.json # for cron and dashboards
```

## Reading results

- **CPU**. Score v2 uses the median of three trials for AES, SHA-256, gzip and the prime sieve. Compare runs with the same score version. Efficiency is the speedup divided by thread count. Linux cgroups can limit CPU capacity. Steal measures the system-wide share of CPU time taken by the hypervisor.
- **Memory**. After warmup, read, write and copy rates use GiB/s. Range is the difference between the fastest and slowest trials. A working set that fits in cache can reflect cache latency. Low available memory reduces the buffer size or skips the test.
- **Disk**. The preflight check reserves 512 MiB of free space and can reduce the file to 256 MiB. Check the directory and filesystem in the report. Sequential writes use one `fsync` per run. Random writes sync every 32 operations and at the end. Reads use the warm OS page cache. IOPS counts operations per second. The p50 and p95 values show the time within which 50% and 95% of operations completed.
- **Network speed**. Ookla selects nodes by region or ID. Cloudflare uses the edge serving your route. Per-node ceilings are 1152 MiB and 450 MiB respectively. `-traffic-limit` covers speed test payload across attempts. Protocol overhead, TCP retransmissions and other tests add traffic. Upload rates count acknowledged requests. CV is the standard deviation of interval rates as a percentage of the mean. Very short runs may lack samples. TCP idle/load compares connection times before and during transfer.
- **Latency and routing**. DNS time is separate. Each target shows the method, minimum, median, maximum, loss and mean absolute difference between successive replies (jitter). TCP/443 is the fallback for ICMP. Unprivileged runs use `traceroute` or `tracepath` when available. An asterisk marks a missing reply. MTU describes the interface. `-no-ipv6` skips IPv6 probes and explicit AAAA checks. The OS resolver can still use IPv6.
- **Services**. Read the DNS → TCP → TLS → HTTP path alongside the reported reason. A minus marks a skipped step and an exclamation mark identifies a problem. Refusals, timeouts, certificate failures and bot challenges alone do not establish filtering. Region and catalogue results depend on the service response.
- **IP and domains**. Geolocation prefers HTTPS and marks HTTP fallback data as unverified. Only DNSBL zones passing [control queries](https://www.rfc-editor.org/rfc/rfc5782.html#section-5) count towards IP reputation. Domain reports use whois.com, registration data from RDAP, WHOIS on port 43 when needed and current DNS records.

## Development

```bash
make lint     # gofmt + go vet + go test
make build    # ./serverok
make build-all VERSION=v1.0.0   # release archives for 7 platforms in dist/
```

A merge into `main` runs CI. Release publication requires a separate decision by the owner after verification. A version tag triggers `release.yml` to attest the build provenance and publish archives with `checksums.txt`. For releases that include attestations, verify a downloaded archive with `gh attestation verify serverok_linux_amd64.tar.gz --repo Zagorsky17/ServerOk`.

## Architecture

```
cmd/serverok/          flags, menu, test registry
internal/ui/          ANSI colors, frame, table and menu rendering
internal/runner/      test registry and execution (timeouts, Ctrl+C)
internal/sysinfo/     hardware and OS facts (/proc, sysfs, gopsutil)
internal/bench/       CPU, memory and disk benchmarks
internal/netcheck/    speedtest, latency, traceroute, ports, stack
internal/ipinfo/      geolocation, RDAP, DNSBL
internal/unblock/     streaming and AI service probes
internal/blocking/    messenger and social network blocking (DNS/TCP/TLS/HTTP)
internal/whois/       domain lookups: whois.com, RDAP, WHOIS port 43, DNS records
internal/report/      data model + text/JSON/Markdown renderers
```

Adding a test means appending one `runner.Test` in
`cmd/serverok/tests.go` — the menu, the `-test` flag and the report order
all derive from that registry.

## Technologies

* **[Go](https://go.dev/)** (1.27.5+) — the whole tool is a single dependency-free
  static binary. The target server needs no separate runtime or interpreter.
* **[gopsutil](https://github.com/shirou/gopsutil)** — cross-platform host,
  CPU, memory and disk facts for System Information.
* **[speedtest-go](https://github.com/showwin/speedtest-go)** — speedtest.net
  client for the Network Speedtest.
* **[golang.org/x/net](https://pkg.go.dev/golang.org/x/net)** — raw ICMP
  sockets for latency probing and IDN (punycode) conversion for domain lookups.
* **[golang.org/x/term](https://pkg.go.dev/golang.org/x/term)** — TTY
  detection for the interactive menu vs. non-interactive (`-all`/cron) mode.
* **[golang.org/x/text](https://pkg.go.dev/golang.org/x/text/width)** — character widths for terminal alignment.

## License

MIT — see [LICENSE](LICENSE).
