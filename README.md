# Freedom

Freedom redirects application traffic through a local backend on Linux, macOS, and Windows. TLS record fragmentation applies to outbound HTTPS over TCP port 443 across domains. Connectivity depends on the network and destination.

## Run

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
