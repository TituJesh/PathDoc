import socket
from unittest.mock import patch

import dns.exception
import dns.message
import dns.rcode
import dns.resolver
import pytest

from pathdoctor import probes
from pathdoctor.models import Request


def test_dns_multiple_addresses_and_direct_errors(monkeypatch):
    rows = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 80)), (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", 80))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: rows)
    class Resolver:
        nameservers = ["192.0.2.53"]
        def resolve(self, host, record_type, **kwargs):
            if record_type == "A":
                return ["192.0.2.1", "192.0.2.2"]
            if record_type == "AAAA":
                raise dns.resolver.NXDOMAIN
            raise dns.exception.Timeout
    monkeypatch.setattr(dns.resolver, "Resolver", Resolver)
    result = probes.dns_check("example.test", 80, 5)
    assert result["observed"]["system_addresses"] == ["192.0.2.1", "192.0.2.2"]
    assert result["observed"]["records"]["AAAA"]["status"] == "nxdomain"
    assert result["observed"]["records"]["CNAME"]["status"] == "timeout"
    assert result["status"] == "PASS"  # System resolution and direct DNS may differ.


def test_dns_failure_does_not_invent_nxdomain(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("contains a secret")
    monkeypatch.setattr(probes, "resolve", fail)
    result = probes.dns_check("127.0.0.1", 80, 5)
    assert result["status"] == "FAIL"
    assert result["error_category"] == "resolution_error"
    assert "secret" not in str(result)


@pytest.mark.parametrize("rcode,name", [(dns.rcode.SERVFAIL, "SERVFAIL"), (dns.rcode.REFUSED, "REFUSED")])
def test_dns_observed_server_errors(monkeypatch, rcode, name):
    monkeypatch.setattr(probes, "resolve", lambda *args: [])
    query = dns.message.make_query("example.test", "A")
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    class Resolver:
        nameservers = ["192.0.2.53"]
        def resolve(self, *args, **kwargs):
            raise dns.resolver.NoNameservers(request=query, errors=[("192.0.2.53", False, 53, "server returned error", response)])
    monkeypatch.setattr(dns.resolver, "Resolver", Resolver)
    result = probes.dns_check("example.test", 80, 5)
    assert result["observed"]["records"]["A"]["response_codes"] == [name]


def test_socket_error_classes():
    assert probes.error_kind(ConnectionRefusedError()) == "connection_refused"
    assert probes.error_kind(TimeoutError()) == "timeout"
    assert probes.error_kind(socket.gaierror()) == "resolution_error"


def test_worker_exception_does_not_disclose_error(monkeypatch):
    def fail(*args):
        raise OSError("password=secret")
    monkeypatch.setattr(probes, "connect", fail)
    result = probes.run_probe("tcp", Request(target="localhost", port=80))
    assert result["status"] == "FAIL"
    assert "secret" not in str(result)
