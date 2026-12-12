"""`configure --tray-command` must store clean tokens (no embedded quotes), also for paths with spaces."""
import json

from openguard_agent import cli


def _tray(tmp_path, value):
    exe = tmp_path / "Program Files" / "OpenGuardKids"
    exe.mkdir(parents=True)
    return exe, cli.main(["--data-dir", str(tmp_path), "configure", "--tray-command", value.replace("{exe}", str(exe / "openguard-tray.exe"))])


def test_plain_path_with_spaces_is_one_token(tmp_path):
    exe = tmp_path / "Program Files" / "OpenGuardKids"
    exe.mkdir(parents=True)
    target = exe / "openguard-tray.exe"
    target.write_bytes(b"")
    assert cli.main(["--data-dir", str(tmp_path), "configure", "--tray-command", str(target)]) == 0
    cfg = json.loads((tmp_path / "config.json").read_text())
    assert cfg["tray_command"] == [str(target)]


def test_quoted_command_line_has_clean_tokens(tmp_path):
    assert cli.main(["--data-dir", str(tmp_path), "configure", "--tray-command", '"pythonw.exe" -m openguard_agent tray']) == 0
    cfg = json.loads((tmp_path / "config.json").read_text())
    assert cfg["tray_command"] == ["pythonw.exe", "-m", "openguard_agent", "tray"]
