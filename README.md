# Freedom

Freedom uses a temporary sing-box TUN interface on Linux, macOS, and Windows. System routing covers outbound IPv4 and IPv6 traffic across TCP and UDP ports without an IP or domain list. TLS record fragmentation applies to TCP ClientHello messages carrying a hostname on any port. Other traffic uses direct forwarding. Connectivity depends on the network and destination.

## Standalone releases

Download the archive for your OS and CPU from [GitHub Releases](https://github.com/christiandoxa/freedom/releases) and extract the entire `freedom` folder. Each archive includes Python and the libraries needed to run the executable.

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

Freedom uses the OS routing table. Loopback and more specific system routes may still be used by the OS. Existing DNS settings remain in use. [sing-box TUN documentation](https://sing-box.sagernet.org/configuration/inbound/tun/)

## Dependency setup

Freedom lists missing tools and offers to install them. Enter `y` to approve.

Linux requires kernel TUN support. Installing missing `sudo` from a regular account requires `su` and the system package manager. Freedom checks the SHA-256 digest of downloaded sing-box releases. Automatic binary installs support x64 and ARM64.

For unattended runs, install the dependencies before starting Freedom.

## Manual proxy

Add `--proxy-only` to run a local sing-box HTTP proxy. Point the application at `http://127.0.0.1:18443`.

## Continuous integration

GitHub Actions checks installation prompts and local proxy requests on Linux, macOS, and Windows. It also tests IPv4 and IPv6 TUN routing, TCP and UDP forwarding on ports other than 443, and route cleanup on each OS.

The release workflow builds and tests each standalone archive on its target OS and CPU. Pushing a `v*` tag publishes the archives and their SHA-256 checksums.
