import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import freedom


class DependencyTests(unittest.TestCase):
    def test_standalone_elevation_relaunches_the_executable(self):
        with patch.object(freedom.sys, "frozen", True, create=True), patch.dict(freedom.os.environ):
            self.assertEqual(freedom.elevation_command(), [freedom.sys.executable])
            self.assertEqual(freedom.os.environ["PYINSTALLER_RESET_ENVIRONMENT"], "1")

    @patch("freedom.install_linux_packages")
    @patch("freedom.install_tpws")
    @patch("freedom.shutil.which", return_value=None)
    @patch("freedom.os.geteuid", return_value=1000, create=True)
    def test_linux_decline_starts_no_installation(self, uid, which, tpws, packages):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input", return_value="n"):
            stdin.isatty.return_value = True
            with self.assertRaisesRegex(RuntimeError, "Installation declined"):
                freedom.ensure_linux_dependencies()
        tpws.assert_not_called()
        packages.assert_not_called()

    @patch("freedom.install_linux_packages")
    @patch("freedom.install_tpws")
    @patch("freedom.shutil.which", side_effect=lambda name, **_: name if name == "sudo" else None)
    @patch("freedom.os.geteuid", return_value=1000, create=True)
    def test_linux_installs_only_missing_tools_after_approval(self, uid, which, tpws, packages):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input", return_value="y") as ask:
            stdin.isatty.return_value = True
            freedom.ensure_linux_dependencies()
        ask.assert_called_once()
        packages.assert_called_once_with(["nftables"])
        tpws.assert_called_once()

    def test_noninteractive_installation_explains_how_to_approve(self):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input") as ask:
            stdin.isatty.return_value = False
            with self.assertRaisesRegex(RuntimeError, "interactive terminal"):
                freedom.confirm_install(["tpws"])
        ask.assert_not_called()

    def test_existing_backend_does_not_prompt(self):
        with patch("freedom.shutil.which", return_value="sing-box"), patch(
            "freedom.compatible_sing_box", return_value=True
        ), patch("freedom.confirm_install") as confirm:
            self.assertEqual(freedom.ensure_sing_box(), "sing-box")
        confirm.assert_not_called()

    def test_missing_backend_is_installed_only_after_approval(self):
        with TemporaryDirectory() as home, patch("freedom.Path.home", return_value=Path(home)), patch(
            "freedom.shutil.which", return_value=None
        ), patch("freedom.architecture", return_value="amd64"), patch(
            "freedom.confirm_install"
        ) as confirm, patch("freedom.install_sing_box") as install:
            binary = freedom.ensure_sing_box()
        confirm.assert_called_once()
        runtime, asset, checksum, executable = install.call_args.args
        self.assertEqual(binary, str(runtime / executable))
        self.assertTrue(asset.startswith(runtime.name))
        self.assertIn(checksum, freedom.SING_BOX_SHA256.values())

    def test_download_rejects_a_wrong_checksum(self):
        with TemporaryDirectory() as directory, patch("freedom.urlopen") as open_url:
            response = open_url.return_value.__enter__.return_value
            response.geturl.return_value = "https://example.com/archive"
            response.read.return_value = b"unverified data"
            output = Path(directory) / "archive"
            digest = hashlib.sha256(b"expected bytes").hexdigest()
            with self.assertRaisesRegex(RuntimeError, "Checksum verification failed"):
                freedom.download_verified("https://example.com/archive", digest, output)
            self.assertFalse(output.exists())
