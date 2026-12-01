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


def _install_fake_http(monkeypatch, responder):
    dispatched = []

    def send(_adapter, request, **_kwargs):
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
