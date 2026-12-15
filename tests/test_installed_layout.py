from pathlib import Path

from verify_installed import installed_python


def test_windows_hosted_python_layout(tmp_path: Path):
    executable = tmp_path / "python.exe"
    executable.touch()
    assert installed_python(tmp_path, windows=True) == executable


def test_windows_virtual_environment_layout(tmp_path: Path):
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    executable = scripts / "python.exe"
    executable.touch()
    assert installed_python(tmp_path, windows=True) == executable


def test_unix_virtual_environment_layout(tmp_path: Path):
    assert installed_python(tmp_path, windows=False) == tmp_path / "bin" / "python"
