# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import importlib
import socket
import sys
from types import ModuleType, SimpleNamespace

import pytest
import requests
from requests.adapters import HTTPAdapter
from requests.models import Response


@pytest.fixture
def connector_module(monkeypatch):
    phantom = ModuleType("phantom")
    phantom.app = SimpleNamespace(APP_SUCCESS="success", APP_ERROR="error")
    phantom.vault = ModuleType("phantom.vault")

    action_result_module = ModuleType("phantom.action_result")

    class ActionResult:
        def __init__(self, param):
            self.param = param
            self.data = []

        def add_data(self, data):
            self.data.append(data)

        def set_status(self, status):
            return status

    action_result_module.ActionResult = ActionResult

    base_connector_module = ModuleType("phantom.base_connector")
    base_connector_module.BaseConnector = type("BaseConnector", (), {})

    vault_module = ModuleType("phantom.vault")
    vault_module.Vault = object
    phantom.vault = vault_module

    pytmv1 = ModuleType("pytmv1")
    pytmv1.Client = type("Client", (), {})
    for name in (
        "AccountRequest",
        "AlertStatus",
        "CollectFileRequest",
        "CollectFileTaskResp",
        "EmailMessageIdRequest",
        "EmailMessageUIdRequest",
        "EndpointRequest",
        "EndpointSecurityEndpoint",
        "ExceptionObject",
        "InvestigationResult",
        "ObjectRequest",
        "ObjectType",
        "SaeAlert",
        "SuspiciousObject",
        "SuspiciousObjectRequest",
        "TerminateProcessRequest",
        "TiAlert",
    ):
        setattr(pytmv1, name, type(name, (), {}))
    pytmv1.ResultCode = type("ResultCode", (), {"ERROR": "error"})

    for name, module in (
        ("phantom", phantom),
        ("phantom.action_result", action_result_module),
        ("phantom.base_connector", base_connector_module),
        ("phantom.vault", vault_module),
        ("pytmv1", pytmv1),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    sys.modules.pop("trendmicrovisionone_connector", None)
    module = importlib.import_module("trendmicrovisionone_connector")
    monkeypatch.setitem(sys.modules, "trendmicrovisionone_connector", module)
    return module


def _connector(module, client_factory):
    connector = module.TrendMicroVisionOneConnector.__new__(module.TrendMicroVisionOneConnector)
    connector.save_progress = lambda *_args: None
    connector.get_action_identifier = lambda: "start_analysis"
    connector.add_action_result = lambda action_result: action_result
    connector._get_client = client_factory
    connector.debug_print = lambda *_args: None
    connector.supported_actions = {"start_analysis": connector._handle_start_analysis}
    return connector


def _install_fake_http(monkeypatch, responder, connection_targets=None, proxy_settings=None):
    dispatched = []

    def send(adapter, request, **kwargs):
        if proxy_settings is not None:
            proxies = kwargs.get("proxies")
            proxy_settings.append(
                (
                    requests.utils.select_proxy(request.url, proxies),
                    adapter.request_url(request, proxies),
                    request.headers.get("Host"),
                )
            )
        if connection_targets is not None:
            host_params, pool_kwargs = adapter.build_connection_pool_key_attributes(request, kwargs.get("verify", True), kwargs.get("cert"))
            connection_targets.append(
                (
                    host_params["host"],
                    pool_kwargs.get("assert_hostname"),
                    pool_kwargs.get("server_hostname"),
                )
            )
        dispatched.append(request.url)
        return responder(request)

    monkeypatch.setattr(HTTPAdapter, "send", send)
    return dispatched


def _response(request, status=200, body=b"sample", headers=None):
    response = Response()
    response.status_code = status
    response._content = body
    response.headers.update(headers or {})
    response.url = request.url
    response.request = request
    return response


def _success_client(events):
    class Submission:
        result_code = "success"
        error = None
        response = SimpleNamespace(model_dump=lambda: {"submit_id": "test-id"})

    class Sandbox:
        def submit_file(self, **kwargs):
            events.append(("submit", kwargs))
            return Submission()

    return SimpleNamespace(sandbox=Sandbox())


def test_start_analysis_blocks_loopback_before_dispatch_or_client(connector_module, monkeypatch, caplog):
    events = []
    dispatched = _install_fake_http(monkeypatch, lambda request: _response(request))
    connector = _connector(connector_module, lambda: events.append("client"))
    caplog.set_level("INFO", logger="ssrf")

    with pytest.raises(requests.exceptions.InvalidURL, match="File URL rejected by SSRF policy"):
        connector.handle_action(
            {
                "file_url": "http://fixture-user:fixture-secret@127.0.0.1:38630/sample?token=secret-value#private-fragment",  # pragma: allowlist secret
                "file_name": "sample.bin",
            }
        )

    assert dispatched == []
    assert events == []
    assert "fixture-user" not in caplog.text
    assert "fixture-secret" not in caplog.text
    assert "secret-value" not in caplog.text
    assert "private-fragment" not in caplog.text
    assert "127.0.0.1" not in caplog.text


def test_start_analysis_validates_redirect_before_dispatch(connector_module, monkeypatch):
    events = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))],
    )

    def responder(request):
        if request.url == "http://example.com/start":
            return _response(request, status=302, headers={"Location": "http://example.com/second-hop"})
        return _response(request, status=302, headers={"Location": "http://127.0.0.1:38630/internal"})

    dispatched = _install_fake_http(monkeypatch, responder)
    connector = _connector(connector_module, lambda: events.append("client"))

    with pytest.raises(requests.exceptions.InvalidURL, match="File URL rejected by SSRF policy"):
        connector.handle_action({"file_url": "http://example.com/start", "file_name": "sample.bin"})

    assert dispatched == ["http://example.com/start", "http://example.com/second-hop"]
    assert events == []


def test_start_analysis_keeps_supported_public_fetch_and_submission(connector_module, monkeypatch):
    events = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))],
    )

    def responder(request):
        if request.url == "http://example.com/file.bin":
            return _response(request, status=302, headers={"Location": "http://example.com/download.bin"})
        return _response(request, body=b"synthetic file")

    dispatched = _install_fake_http(monkeypatch, responder)
    connector = _connector(connector_module, lambda: (events.append("client"), _success_client(events))[1])

    result = connector.handle_action(
        {
            "file_url": "http://example.com/file.bin",
            "file_name": "sample.bin",
            "document_pass": "document-pass",
            "archive_pass": "archive-pass",
            "arguments": "arguments",
        }
    )

    assert result == "success"
    assert dispatched == ["http://example.com/file.bin", "http://example.com/download.bin"]
    assert events[0] == "client"
    assert events[1] == (
        "submit",
        {
            "file": b"synthetic file",
            "file_name": "sample.bin",
            "document_password": "document-pass",  # pragma: allowlist secret
            "archive_password": "archive-pass",  # pragma: allowlist secret
            "arguments": "arguments",
        },
    )


def test_start_analysis_pins_connection_ip_and_preserves_tls_hostname(connector_module, monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))],
    )
    connection_targets = []
    dispatched = _install_fake_http(
        monkeypatch,
        lambda request: _response(request, body=b"synthetic file"),
        connection_targets=connection_targets,
    )
    connector = _connector(connector_module, lambda: _success_client([]))

    result = connector.handle_action({"file_url": "https://example.com/file.bin", "file_name": "sample.bin"})

    assert result == "success"
    assert dispatched == ["https://example.com/file.bin"]
    assert connection_targets == [("93.184.216.34", "example.com", "example.com")]


def test_start_analysis_blocks_dns_rebinding_before_dispatch_or_client(connector_module, monkeypatch):
    answers = iter(("93.184.216.34", "93.184.216.34", "169.254.169.254"))
    resolver_calls = []

    def changing_resolver(host, port, *_args):
        resolver_calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", changing_resolver)
    events = []
    dispatched = _install_fake_http(monkeypatch, lambda request: _response(request))
    connector = _connector(connector_module, lambda: events.append("client"))

    with pytest.raises(requests.exceptions.InvalidURL, match="File URL rejected by SSRF policy"):
        connector.handle_action({"file_url": "https://example.com/file.bin", "file_name": "sample.bin"})

    assert resolver_calls == ["example.com", "example.com", "example.com"]
    assert dispatched == []
    assert events == []


def test_start_analysis_blocks_dns_rebinding_on_redirect(connector_module, monkeypatch):
    addresses = iter(
        (
            "93.184.216.34",
            "93.184.216.34",
            "93.184.216.34",
            "93.184.216.34",
            "93.184.216.34",
            "169.254.169.254",
        )
    )

    def changing_resolver(host, port, *_args):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(addresses), port or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", changing_resolver)

    def responder(request):
        return _response(
            request,
            status=302,
            headers={"Location": "https://download.example.com/file.bin"},
        )

    events = []
    dispatched = _install_fake_http(monkeypatch, responder)
    connector = _connector(connector_module, lambda: events.append("client"))

    with pytest.raises(requests.exceptions.InvalidURL, match="File URL rejected by SSRF policy"):
        connector.handle_action({"file_url": "https://example.com/start", "file_name": "sample.bin"})

    assert dispatched == ["https://example.com/start"]
    assert events == []


@pytest.mark.parametrize(
    ("scheme", "expected_proxy_target", "expected_tls_hostname"),
    (
        ("http", "http://93.184.216.34/file.bin", None),
        ("https", "/file.bin", "example.com"),
    ),
)
def test_start_analysis_honors_environment_proxy_and_pins_destination(
    connector_module, monkeypatch, scheme, expected_proxy_target, expected_tls_hostname
):
    proxy = "http://proxy.invalid:8080"
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(variable, proxy)
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))],
    )
    proxy_settings = []
    connection_targets = []
    dispatched = _install_fake_http(
        monkeypatch,
        lambda request: _response(request),
        proxy_settings=proxy_settings,
        connection_targets=connection_targets,
    )
    connector = _connector(connector_module, lambda: _success_client([]))

    result = connector.handle_action({"file_url": f"{scheme}://example.com/file.bin", "file_name": "sample.bin"})

    assert result == "success"
    assert dispatched == [f"{scheme}://example.com/file.bin"]
    assert proxy_settings == [(proxy, expected_proxy_target, "example.com")]
    assert connection_targets == [("93.184.216.34", expected_tls_hostname, expected_tls_hostname)]
