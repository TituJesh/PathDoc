import json

from pathdoctor import local_network
from pathdoctor.cli import app
from typer.testing import CliRunner


def test_proxy_presence_never_returns_proxy_values(monkeypatch):
    marker = "super" + "secret"
    monkeypatch.setenv("http_proxy", "http://" + "username:" + marker + "@127.0.0.1:8888")
    result = local_network.proxies()
    assert result["status"] == "available"
    assert result["configured"]["http"] is True
    assert marker not in json.dumps(result)
    assert "username" not in json.dumps(result)


def test_interfaces_map_valid_addresses_without_raw_fields(monkeypatch):
    monkeypatch.setattr(local_network.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_network.socket, "if_nameindex", lambda: [(3, "eth0")])
    monkeypatch.setattr(local_network.shutil, "which", lambda name: "/sbin/ip")
    monkeypatch.setattr(local_network, "_command_json", lambda args: [{"ifindex": 3, "addr_info": [{"local": "192.0.2.7", "prefixlen": 24, "unused": "redaction-marker"}, {"local": "bad", "prefixlen": 8}]}])
    result = local_network.interfaces()
    assert result["address_status"] == "available"
    assert result["items"][0]["addresses"] == [{"address": "192.0.2.7", "prefix_length": 24}]
    assert "redaction-marker" not in json.dumps(result)


def test_linux_route_parsing_and_bounds(monkeypatch):
    monkeypatch.setattr(local_network.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_network.shutil, "which", lambda name: "/sbin/ip")
    monkeypatch.setattr(local_network, "_command_json", lambda args: [{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0", "metric": 10}] * 65)
    result = local_network.routes()
    assert result["status"] == "available"
    assert result["truncated"] is True
    assert len(result["items"]) == 64
    assert result["items"][0] == {"destination": "default", "gateway": "192.0.2.1", "interface_index": None, "interface": "eth0", "metric": 10}


def test_windows_route_parsing_and_failure(monkeypatch):
    monkeypatch.setattr(local_network.platform, "system", lambda: "Windows")
    monkeypatch.setattr(local_network.shutil, "which", lambda name: "powershell.exe")
    monkeypatch.setattr(local_network, "_command_json", lambda args: [{"DestinationPrefix": "0.0.0.0/0", "NextHop": "192.0.2.1", "InterfaceIndex": 3, "RouteMetric": 25}])
    result = local_network.routes()
    assert result["items"][0]["destination"] == "0.0.0.0/0"
    assert result["items"][0]["interface_index"] == 3
    monkeypatch.setattr(local_network, "_command_json", lambda args: None)
    monkeypatch.setattr(local_network, "_command_output", lambda args, timeout=5: None)
    assert local_network.routes()["status"] == "unknown"


def test_windows_route_fallback_parses_real_format_without_exposing_other_lines(monkeypatch):
    monkeypatch.setattr(local_network.platform, "system", lambda: "Windows")
    monkeypatch.setattr(local_network.shutil, "which", lambda name: name)
    monkeypatch.setattr(local_network, "_command_json", lambda args: None)
    monkeypatch.setattr(local_network, "_command_output", lambda args, timeout=5: b"Interface 1: private-adapter\n  0.0.0.0 0.0.0.0 192.0.2.1 192.0.2.15 25\n  127.0.0.0 255.0.0.0 On-link 127.0.0.1 331\n")
    result = local_network.routes()
    assert result["status"] == "available"
    assert result["items"][0]["destination"] == "0.0.0.0/0"
    assert result["items"][1]["gateway"] is None
    assert "private-adapter" not in json.dumps(result)


def test_doctor_local_network_opt_in():
    result = CliRunner().invoke(app, ["doctor", "--local-network", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)["local_network"]
    assert set(data) == {"hostname", "interfaces", "routes", "proxies"}
    assert data["hostname"]["status"] in ("available", "unavailable")
    assert data["interfaces"]["status"] in ("available", "unavailable")
    assert data["routes"]["status"] in ("available", "unavailable", "unknown")
    assert data["proxies"]["status"] in ("available", "unknown")
