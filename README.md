# Freedom

`freedom.py` runs a local web proxy on Linux, macOS, and Windows. The same settings apply to all domains. Connectivity depends on the network and the destination.

## Linux

- Linux with IPv4 and IPv6 loopback, Python 3, `sudo`, and `nftables`.
- [`tpws` from zapret](https://github.com/bol-van/zapret/tree/master/tpws), installed in a system executable directory such as `/usr/local/bin`.
- An available local TCP port `18443`.

## Run

```sh
./freedom.py
```

The script requests `sudo` to manage its `nftables` table and runs in the foreground. Press `Ctrl+C` to stop the proxy and remove its redirection rules.
On Linux, this mode redirects outbound public HTTPS over TCP port 443.

## macOS and Windows

Install Python 3 and Node.js 24 or newer, then install the [GreenTunnel](https://github.com/SadeghHayeri/GreenTunnel) dependency from this directory.

```sh
npm ci
```

Run `python3 freedom.py` on macOS or `py -3 freedom.py` on Windows. The proxy listens on `127.0.0.1:18443` and uses the OS proxy setting for applications that honor it. Press `Ctrl+C` to stop and restore the proxy setting.

Add `--proxy-only` on any supported OS to configure an application manually. Use `http://127.0.0.1:18443` as its proxy.

## Continuous integration

GitHub Actions checks local HTTP and HTTPS requests through the proxy on Linux, macOS, and Windows. Linux also checks that the transparent proxy starts and removes its `nftables` rules on stop.
