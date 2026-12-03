from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch

from proxy_smoke import SCRIPT


def main():
    app = runpy.run_path(str(SCRIPT))
    backend = app["ensure_sing_box"]()
    name, _ = app["tor_archive_name"]()
    windows = sys.platform == "win32"
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
    with TemporaryDirectory(ignore_cleanup_errors=windows) as temp:
        directory = Path(temp)
        with tarfile.open(Path("dist/freedom") / name) as archive:
            archive.extractall(directory, filter="data")
        tor = directory / "tor" / ("tor.exe" if windows else "tor")
        with patch.dict(app["built_in_spotify_relay"].__globals__, ensure_tor=lambda: tor):
            with app["built_in_spotify_relay"](backend) as relay, ExitStack() as processes:
                config = app["sing_box_config"](True, spotify_relay=relay)
                config["inbounds"][0]["listen_port"] = app["loopback_port"]()
                for name, settings in (("probe", config), ("relay", relay.config)):
                    path = directory / f"{name}.json"
                    path.write_text(json.dumps(settings), encoding="utf-8")
                    child = subprocess.Popen([backend, "run", "-c", str(path)], **group)
                    processes.callback(app["stop_child"], child, 8)
                deadline = monotonic() + 105
                while monotonic() < deadline:
                    if relay.reachable("relay"):
                        print("The generated profile reached Spotify Desktop and Web Player endpoints.")
                        return
                    sleep(4)
                raise AssertionError("The built-in relay did not reach Spotify.")


if __name__ == "__main__":
    main()
