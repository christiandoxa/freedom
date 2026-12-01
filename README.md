# Freedom

`freedom.py` temporarily redirects outbound public HTTPS traffic on TCP port 443 through a local `tpws` proxy on Linux. The same settings apply to all domains. Connectivity depends on the network and the destination.

## Requirements

- Linux with IPv4 and IPv6 loopback, Python 3, `sudo`, and `nftables`.
- [`tpws` from zapret](https://github.com/bol-van/zapret/tree/master/tpws), installed in a system executable directory such as `/usr/local/bin`.
- An available local TCP port `18443`.

## Run

```sh
./freedom.py
```

The script requests `sudo` to manage its `nftables` table and runs in the foreground. Press `Ctrl+C` to stop the proxy and remove its redirection rules.
