# Freedom

Freedom uses a temporary sing-box TUN interface on Linux, macOS, and Windows. System routing covers outbound IPv4 traffic and adds IPv6 when the system already has an outbound IPv6 route. Freedom starts with an intact TLS ClientHello. It can retry a complete ClientHello with TLS record fragmentation while still listening for the direct response. Freedom sends later client data once through the selected connection.

Automatic and direct modes forward QUIC. In explicit `records` and `packets` modes, Freedom rejects QUIC on UDP port 443 so browsers can fall back to HTTPS over TCP.

In automatic mode, established TLS connections share one event loop. A slow receiver applies backpressure to its own data stream. Freedom leaves idle sessions open while both directions are connected. Once one side ends its stream, Freedom allows the other side to finish and releases the connection after two minutes without forwarding progress. Applications still need to reconnect if the underlying network connection breaks.

## Standalone releases

Download the archive for your OS and CPU from [GitHub Releases](https://github.com/christiandoxa/freedom/releases) and extract the entire `freedom` folder. Each archive includes Python, its libraries, and the verified Tor Expert Bundle used by the built-in relay.

| OS | Archives | Run from the extracted folder |
| --- | --- | --- |
| Linux | `freedom-linux-x64.tar.gz`, `freedom-linux-arm64.tar.gz` | `./freedom` |
| macOS | `freedom-macos-x64.tar.gz`, `freedom-macos-arm64.tar.gz` | `./freedom` |
| Windows | `freedom-windows-x64.zip`, `freedom-windows-arm64.zip` | `.\freedom.exe` |

Linux builds use Ubuntu 22.04 as the glibc baseline. On macOS, use `x64` for Intel and `arm64` for Apple silicon. Windows and macOS binaries ship without a publisher signature. Use `SHA256SUMS` from the release to verify the downloaded archive.

Run Freedom in an interactive terminal. It requests administrator privileges and offers to install any missing networking tools. Press `Ctrl+C` in the running terminal to stop Freedom and restore routing.

## Run from source

Install Python 3.8 or newer and run the script from an interactive terminal.

| OS | Command |
| --- | --- |
| Linux | `./freedom.py` |
| macOS | `python3 freedom.py` |
| Windows | `py -3 freedom.py` |

The default mode requests administrator privileges and runs in the foreground. Press `Ctrl+C` in the running terminal to stop the backend and restore routing.

Freedom keeps private, shared, link-local, and local multicast destinations on the system route. It also preserves specific routes present when it starts, including routes installed by a VPN. Existing DNS settings remain in use. [sing-box TUN documentation](https://sing-box.sagernet.org/configuration/inbound/tun/)

### Automatic direct routes

Run Freedom without options. No host list is required. Freedom uses local connection metadata and keeps learned routes only for the current run. It does not send extra requests to test destinations.

Freedom checks system routes about every five seconds. After a direct handshake failure or an unanswered transfer, it checks about once a second for five seconds. A change of gateway, interface or route clears recent latency estimates and retry cooldowns. Learned services need fresh traffic in both directions before they qualify again. Newly detected system destinations use direct TLS. A temporary failure to read the route table keeps the last known state. Restart Freedom to change the initial TUN exclusions or enable IPv6 if it was unavailable at startup.

A new destination gets two seconds before a parallel attempt and up to 11 seconds of silence before relay fallback. Successful direct exchanges adjust those budgets per IP and TCP port to 0.4–3.5 seconds and 3–11 seconds, respectively. Samples expire after two minutes. A partial TLS response gets 1.5 seconds to make progress. When both direct paths recently failed for the same IP and port, a ready relay can join the next silent handshake earlier. A direct response can still win.

If a client disconnects after 0.25–3.5 seconds with no TLS response, Freedom starts the parallel attempt sooner on the next connection to that IP and port. Once the parallel attempt is running, Freedom can learn from waits of up to 11 seconds and a ready relay can join sooner. Each path gets a head start of up to one sixth of the observed wait. A later cancellation cannot undo a concurrent direct success. The hint expires after 20 seconds and clears on direct success or a route change. The summary counts accepted hints as `short_client_waits`. Freedom cannot extend an application's own timeout.

When at least half of four or more recent direct attempts to a destination fail, Freedom can start the parallel attempt within one second. Each IP and TCP port has its own history of up to 64 direct results. Freedom ignores results after 20 seconds and keeps at most 512 destination histories. A burst of TCP retransmissions gives previously fast connections more time to respond for six seconds. These system-wide counters only indicate possible packet loss. Unrelated connections can affect them.

On Linux, Freedom keeps established TCP sockets on the system path as the tunnel starts. With `ip` and `ss` available, it also learns from recent two-way traffic on public TCP connections. It matches a live direct TLS stream to a unique tunnel socket using byte counts, then tracks that socket by its tuple and kernel cookie. Ambiguous or incomplete observations can be checked again while the stream remains open. New connections from the same user to the same IP and TCP port can use the system route. Existing tunnel sessions stay in the tunnel. A ten-second reconnect window follows the last healthy observation. If that preference expires, new traffic in both directions on the same preserved socket can renew it. A reused socket tuple or a change of route invalidates the old measurements.

On macOS and Windows, Freedom checks for repeated established TCP connections to the same service at startup. macOS also checks transferred bytes. Windows requires the same owning process. These startup exclusions cover the entire IP address for the current run. During the run, Freedom updates a temporary [sing-box rule set](https://sing-box.sagernet.org/en/docs/configuration/rule-set/) for live, active direct TLS streams. New TCP connections to the same IP and port can use the direct outbound inside the tunnel. The rule is withdrawn when the stream ends, goes idle for two minutes or conflicts with an active fallback stream. Existing connections keep their selected path.

Different sites can share an IP address and port. A native route can therefore affect other sites on the same endpoint. Connections opened through the TUN can reconnect after Freedom stops.

An older working connection can outlive a problem opening new ones. Freedom suspends the learned preference for new connections while a two-path timeout hint applies or until ten seconds after a repeated direct failure cooldown ends. A successful direct handshake clears these signals. On Linux, when `ss` provides both timestamps, a native socket stops renewing the preference 30 seconds after its first observed unanswered send. Further sends keep the same timer until data arrives or the socket disappears. Existing connections keep their routes.

### Recovery and diagnostics

Freedom tracks live TLS transfers until they close, including transfers beyond the 512-entry timing cache. If a client sends data and receives nothing for 30 seconds, Freedom marks that stream as unanswered. The timer and any outstanding warning survive route changes. This suspends the learned route unless another qualifying direct stream to the same IP and port has received data in the last 30 seconds and has no outstanding send. Active fallback streams and recent handshake failures still take priority. A reply clears the warning on the affected stream. Freedom never closes a stream or replays application data on this signal. The application must reconnect if its transport has failed.

Two failed attempts on the same IP, TCP port and path start a one-second cooldown. Further failures double it up to four seconds for direct TLS and 30 seconds for backup paths. If all paths are unavailable, one new connection can try direct TLS early. Other requests with no usable path can wait for that result. The wait limit varies from 1.5 to 3.5 seconds with recent latency and TCP retransmissions, capped by the remaining handshake time. While waiting for a shared check, clients release their active handshake slots. They must acquire a free slot within the same deadline to proceed. Canceled attempts cannot release a newer recovery check.

The local TLS listener handles up to 48 active handshakes. Recovery checks leave the last quarter of the slots for destinations without recent repeated direct failures. At full capacity this leaves 12 slots. Small bursts can borrow up to nine of them. The last three stay available to destinations without an active handshake. Direct connection workers use the same limits. Both pools shrink under load.

During a direct recovery check, each destination can use up to a quarter of the capacity, including clients waiting on its result. The minimum allowance is two so a second client can try another available path. The listener also limits the combined number of active handshakes and clients waiting on checks when admitting more recovery work.

The listener can authenticate a CONNECT request and identify its destination even when all active slots are busy. It allocates an active slot only after reading the opening data. At full capacity up to 60 clients can be sending a CONNECT request or a first TLS record. With 24 active slots this limit is 54. Slower clients can finish later without holding a connection worker.

When a request needs to wait, the listener favors destinations with fewer active handshakes. At full capacity the listener allows up to 96 clients in the handshake queue and up to 96 clients per destination across all stages. Under load, each limit equals the active handshake capacity plus twice that capacity in reserve, with the reserve capped at 48. A request that needs to wait beyond these limits gets HTTP 503 and increments `queue_overflows`. Requests that can start immediately still proceed.

When the listener reaches its reader or total connection limit, additional connections wait in the system listen queue. The summary counts these periods as `accept_waits`. It counts waits for a shared recovery check as `recovery_waits` and records the longest one in `max_recovery_ms`. The longest single wait for acceptance, a handshake slot or recovery appears in `max_queue_ms`. Time spent receiving the opening data is excluded. `queue_timeouts` counts expired waits for a handshake slot.

While a TLS client waits for a slot or a recovery check, Freedom checks for disconnects at intervals of up to 50 ms. During connection setup, a disconnect interrupts pending CONNECT requests to the local backend. Each worker keeps its slot until it exits. Freedom can buffer up to 64 KiB of early data while watching for a disconnect and sends it only to the selected connection. Beyond this limit, unread data can delay detection of a disconnect.

Automatic retries share a limit of 32 concurrent attempts and 32 starts per second. One IP and port can use at most eight of each across all backup paths. Freedom reserves the last quarter of each budget for destinations with little or no usage. This also applies to background workers that keep running after another path wins. If both direct paths close and the relay budget is full, the client can wait for a retry slot within the recovery time limit. These waits also count towards `recovery_waits`.

About every two seconds Freedom checks its CPU use, available memory, active TLS streams and, where available, spare file descriptors. Under CPU or stream pressure the handshake budget drops by up to four slots per check, leaving room for a new destination when possible. Memory and file descriptor limits apply immediately. Capacity recovers by up to four slots per check. Established streams stay open. Missing measurements are skipped. If the temporary rule file cannot be created, macOS and Windows keep the initial routing configuration.

When there are events, automatic mode prints aggregate counts to the terminal about once per minute and on shutdown. The summary contains no addresses, names or message contents. `unanswered` and `resumed` count changes in response activity. `early_probes` counts early direct checks. `retransmit_windows` and `capacity_reductions` count periods of elevated retransmissions and reductions in handshake capacity. `cooldown_skips`, `limited_retries` and `busy_workers` count deferred or skipped attempts. Automatic mode suppresses routine per-connection backend logs. Installation, startup and fatal errors can still contain system details.

Use `--tls-mode records` or `--tls-mode packets` to force fragmentation, or `--tls-mode direct` to forward TLS intact. Explicit modes skip automatic learning. Proxy-only mode defaults to TLS record fragmentation. [sing-box TLS fragmentation](https://sing-box.sagernet.org/configuration/route/rule_action/#tls_fragment)

## Dependency setup

Freedom lists missing tools and offers to install them. Enter `y` to approve.

Linux requires kernel TUN support. Installing missing `sudo` from a regular account requires `su` and the system package manager. Freedom checks the SHA-256 digest of downloaded sing-box releases. Automatic binary installs support x64 and ARM64.

On macOS, Freedom retries Python certificate failures with the system `/usr/bin/curl`. New administrator installs of sing-box go into `/Library/Application Support/Freedom`. The installer runs without Homebrew.

For unattended runs, install the dependencies before starting Freedom.

## Manual proxy

Add `--proxy-only` to run a local sing-box HTTP proxy. Point the application at `http://127.0.0.1:18443`.

## Automatic relay

If both direct paths close before the built-in relay is ready, the client can wait for the remainder of a 35-second window from the start of relay setup. Waiting frees the handshake slot. The summary counts these waits as `relay_waits` and includes them in `max_queue_ms`. An application with a shorter timeout may need to reconnect once the terminal reports `Built-in relay is ready.`

While waiting for relay startup or a response, Freedom can retry the intact TLS ClientHello once after both direct paths close. It does so if the route changes or another direct handshake succeeds for the same IP and port during the wait. This retry keeps the original relay deadline and never resends application data.

On Linux, macOS, and Windows, Freedom prepares a temporary relay profile with the [Tor Expert Bundle](https://www.torproject.org/download/tor/) and [RiseupVPN](https://riseup.net/vpn) when no local profile is available. Relay use depends on the outcome of each TLS handshake. The relay can see the destination of a connection. The client still verifies the server certificate end to end. Freedom continues to try both direct TLS modes while the relay reconnects. After about one minute without a connected relay, Freedom restarts it in the background.

The built-in relay connects over IPv4. If the original destination uses public IPv6, Freedom can resolve the hostname from the ClientHello through the system resolver and use a public IPv4 address for that name. Existing private and specific system routes remain excluded.

To keep selected hosts on the system route in TUN mode, list one hostname or IP address per line in `/etc/freedom/direct-hosts` on Linux or macOS or `%ProgramFiles%\Freedom\direct-hosts` on Windows. Protect the file and its directory with administrator-only write permissions. Freedom resolves the list at startup and keeps traffic to those addresses on the system route.

For a custom relay, supply a trusted [sing-box JSON profile](https://sing-box.sagernet.org/configuration/) with an outbound or endpoint and set `route.final` to its tag. Freedom provides an authenticated loopback SOCKS listener and runs the profile with administrator privileges. Use absolute paths for any files the profile needs.

Place the profile at `/etc/freedom/relay.json` on Linux or macOS, with the file and directories writable only by root. On Windows, use `%ProgramFiles%\Freedom\relay.json` in an administrator-protected directory. Use `--relay-profile FILE` to select a profile for one run. Rename an existing custom relay profile to `relay.json` to use the new default path.

A profile can declare `bootstrap` as an argument list starting with an absolute executable path. Freedom starts the foreground program with the relay and stops both at the end. Use `bootstrap_bypass` for the absolute paths of relay transport executables that need intact TLS handshakes. Set `"ipv4_only": true` for a relay that supports IPv4 only.

Use `--relay-proxy URL` to select a trusted HTTPS CONNECT proxy with a valid certificate or a local SOCKS5 proxy.

```sh
./freedom.py --relay-proxy https://proxy.example:443
./freedom.py --relay-proxy socks5://127.0.0.1:1080
```

## Continuous integration

GitHub Actions uses native Linux, macOS, and Windows runners to check dependency setup, HTTP and HTTPS proxying, IPv4 and IPv6 TUN routing, TLS relay fallback, UDP forwarding, and route cleanup. Loopback tests cover shared recovery waits and reserved capacity at 4, 8, 24 and 48 handshake slots.

The release workflow builds and tests each standalone archive on its target OS and CPU. A manual run can also check the generated relay against public HTTPS URLs supplied for that run. Pushing a `v*` tag publishes the archives and their SHA-256 checksums.

### Linux soak test

Run the 24-hour test in an empty network namespace with the verified backend. It requires Linux, IPv6, TUN, iproute2, OpenSSL and permission to create network namespaces.

For a Docker run, use a Linux container with networking set to `none`, a read-only filesystem, writable temporary storage and no host volumes. Package the test files and verified backend in the image. The test creates two nested network namespaces and checks both source addresses before starting its timer. It accepts inactive, unnumbered kernel interfaces and rejects unexpected interfaces that are up or have addresses.

```sh
sudo unshare --net env FREEDOM_TEST_BACKEND=/absolute/path/to/sing-box python3 -B tests/soak.py
```

Two isolated namespaces exchange TLS data over a virtual link. The test keeps a WebSocket and a chunked HTTPS download open, checks data order, leaves the chat idle for three minutes at a time, verifies new connections under two user IDs and reconnects after deliberate closes. A 24-hour run changes a route every 30 minutes. It reports resident memory and socket counts for Freedom and sing-box about once per minute. A completed run also checks that the original routing policy was restored.

Append a duration in seconds and `--faults` to exercise delay, random packet loss and a complete two-way outage on the isolated link. This requires `tc` with netem and ingress filtering. Linux CI runs `tests/soak.py 75 --faults`. Runs of at least ten minutes extend the outage to 33 seconds to exercise the unanswered-transfer check. The test measures the first new TLS exchange after connectivity returns and checks that existing connections can still exchange data.
