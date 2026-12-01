# Freedom

Freedom redirects application traffic through a local backend on Linux, macOS, and Windows. TLS record fragmentation applies to outbound HTTPS over TCP port 443 across domains. Connectivity depends on the network and destination.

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

| OS | Command | Transparent backend |
| --- | --- | --- |
| Linux | `./freedom.py` | `nftables` and [tpws](https://github.com/bol-van/zapret/tree/master/tpws) |
| macOS | `python3 freedom.py` | [sing-box](https://sing-box.sagernet.org/configuration/inbound/tun/) with a temporary TUN interface |
| Windows | `py -3 freedom.py` | sing-box with a temporary TUN interface |

The default mode requests administrator privileges and runs in the foreground. Press `Ctrl+C` in the running terminal to stop the backend and restore routing.

Linux redirects public TCP connections on port 443. macOS and Windows temporarily route public addresses through the TUN interface. Other routed traffic is forwarded directly.

## Dependency setup

Freedom lists missing tools and offers to install them. Enter `y` to approve.

On Linux, `sudo` and `nftables` use the system package manager. Installing `sudo` from a regular account requires `su` or a root terminal. Freedom checks SHA-256 digests for downloaded `tpws` and sing-box releases. Automatic binary installs support x64 and ARM64.

For unattended runs, install the dependencies before starting Freedom.

## Manual proxy

Add `--proxy-only` to run a local sing-box HTTP proxy. Point the application at `http://127.0.0.1:18443`.

## Continuous integration

GitHub Actions checks installation prompts and local HTTP and HTTPS requests on Linux, macOS, and Windows. It also tests temporary redirection and route cleanup on each OS.

The release workflow builds and tests each standalone archive on its target OS and CPU. Pushing a `v*` tag publishes the archives and their SHA-256 checksums.
