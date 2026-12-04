# Freedom

Freedom uses a temporary sing-box TUN interface on Linux, macOS, and Windows. System routing covers outbound IPv4 traffic and adds IPv6 when the system already has an outbound IPv6 route. With default settings, Freedom tries ordinary TLS first. When the connection closes or stalls before the server responds, Freedom can retry a complete ClientHello over the same route using TLS record fragmentation. It leaves later client data queued until a route responds. The automatic TLS choice uses the connection outcome.

In the default TUN mode, browsers can fall back to HTTPS over TCP when QUIC is detected on UDP port 443. Use `--tls-mode direct` for services that require QUIC.

## Standalone releases

Download the archive for your OS and CPU from [GitHub Releases](https://github.com/christiandoxa/freedom/releases) and extract the entire `freedom` folder. Each archive includes Python, its libraries, and the verified Tor Expert Bundle used by the built-in Spotify relay.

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

Freedom keeps private, shared, link-local, and local multicast destinations on the system route. It also preserves specific routes present when it starts, including routes installed by a VPN. Existing DNS settings remain in use. Restart Freedom after connecting a VPN that adds new routes. [sing-box TUN documentation](https://sing-box.sagernet.org/configuration/inbound/tun/)

Run Freedom without options to choose the TLS route automatically. Use `--tls-mode records` or `--tls-mode packets` to force fragmentation, or `--tls-mode direct` to forward TLS intact. Proxy-only mode defaults to TLS record fragmentation. [sing-box TLS fragmentation](https://sing-box.sagernet.org/configuration/route/rule_action/#tls_fragment)

## Dependency setup

Freedom lists missing tools and offers to install them. Enter `y` to approve.

Linux requires kernel TUN support. Installing missing `sudo` from a regular account requires `su` and the system package manager. Freedom checks the SHA-256 digest of downloaded sing-box releases. Automatic binary installs support x64 and ARM64.

On macOS, Freedom retries Python certificate failures with the system `/usr/bin/curl`. New administrator installs of sing-box go into `/Library/Application Support/Freedom`. The installer runs without Homebrew.

For unattended runs, install the dependencies before starting Freedom.

## Manual proxy

Add `--proxy-only` to run a local sing-box HTTP proxy. Point the application at `http://127.0.0.1:18443`.

## Spotify Desktop and Web Player

Freedom generates a temporary Spotify relay profile automatically on Linux, macOS, and Windows when there is no local profile. It uses the [Tor Expert Bundle](https://www.torproject.org/download/tor/) and [RiseupVPN](https://riseup.net/vpn) to prepare the route. The built-in relay carries Spotify traffic once Spotify Desktop and Web Player checks pass and resolves known Spotify hostnames within the relay. Freedom starts with ordinary routing if profile preparation fails. If you run from source, Freedom offers to download the verified Tor bundle when needed. The standalone package includes it.

On macOS, Freedom checks the built-in relay before installing system routes and checks it again after installation. Spotify checks retry with macOS curl if Python cannot verify a certificate. If the relay fails either readiness check, Freedom exits with the original system routes active.

To use your own relay, supply a trusted [sing-box JSON profile](https://sing-box.sagernet.org/configuration/) with an outbound or endpoint that can reach Spotify and set `route.final` to its tag. Use absolute paths for any files the profile needs. Freedom supplies an authenticated loopback SOCKS listener and runs the profile with administrator privileges.

Place the profile at `/etc/freedom/spotify-relay.json` on Linux or macOS, with the file and directories writable only by root. On Windows, use `%ProgramFiles%\Freedom\spotify-relay.json` in an administrator-protected directory. Freedom reads it when started normally. To select a profile for one run, use `./freedom.py --spotify-relay /path/to/relay.json`, or pass the same option to the standalone executable.

For a local Spotify profile, Freedom starts the relay after two failed direct checks and waits for Spotify to respond. The active relay carries Spotify Desktop TCP traffic and recognized Web Player domains. Reload `open.spotify.com` after the terminal reports that the relay is ready if the browser already attempted to connect. Freedom keeps the relay active until it stops or the relay exits. Ordinary routing continues while the relay starts or retries.

If the profile needs a separate foreground program, add a top-level `bootstrap` array with the executable's absolute path followed by its arguments. Freedom starts that program with the relay and stops both at the end of the session.

Add the absolute paths of relay transport executables to `bootstrap_bypass` if they need intact TLS handshakes. Freedom applies this only to TCP connections from those executables.

Set `"ipv4_only": true` for a relay that only supports IPv4. While the relay is selected, Freedom rejects IPv6 TCP connections from Spotify Desktop promptly so it can retry over IPv4. Freedom passes known Web Player hostnames to the relay when the browser selects IPv6.

Use `--spotify-proxy URL` to select a trusted proxy for Spotify Desktop and Web Player directly. Freedom forwards their TLS handshakes intact. The HTTPS proxy must support CONNECT and present a trusted certificate. A SOCKS5 proxy must listen on `127.0.0.1`.

```sh
./freedom.py --spotify-proxy https://proxy.example:443
./freedom.py --spotify-proxy socks5://127.0.0.1:1080
```

## Continuous integration

GitHub Actions checks installation prompts, local proxy requests, and IPv4 and IPv6 TUN routing on Linux, macOS, and Windows. Each OS also tests relay selection by process and web hostname, TCP and UDP forwarding on ports other than 443, and route cleanup.

The release workflow builds and tests each standalone archive on its target OS and CPU. A manual run also verifies Spotify in headless Chrome with system routing active on Mac Intel and Apple Silicon. Pushing a `v*` tag publishes the archives and their SHA-256 checksums.
