import asyncio

import httpx
import pytest

from src.sii import (
    AuthReason,
    SiiException,
    classify_aut2000_response,
    sanitize_url,
    sanitized_redirect_chain,
)
from src.sii import AuthenticationAttemptError, SiiRecipientClient


LOGIN_HTML = """
<html><title>Autenticación</title><body>
<form action="https://herculesr.sii.cl/cgi_AUT2000/CAutInicio.cgi">
  <input name="referencia" value="">
  Certificado digital
</form>
</body></html>
"""

LOOKUP_HTML = """
<html><body><form method="post" action="/cvc_cgi/dte/ce_consulta_rut">
  <input name="RUT_EMP"><input name="DV_EMP"><input name="ACEPTAR" value="Consultar">
</form></body></html>
"""

REJECTED_HTML = """
<html><body><h2>CONEXIÓN SEGURA</h2>
<p>Certificado Digital inválido. Intente ingresar nuevamente su Certificado Digital.</p>
</body></html>
"""

BLOCKED_HTML = "<html><body>Requested URL was rejected. Support ID: 123456789</body></html>"


def response(status: int, url: str, html: str) -> httpx.Response:
    return httpx.Response(status, request=httpx.Request("GET", url), text=html)


@pytest.mark.parametrize(
    ("status", "url", "html", "expected"),
    [
        (200, "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut", LOOKUP_HTML, AuthReason.AUTHENTICATED),
        (200, "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html", LOGIN_HTML, AuthReason.SESSION_NOT_ESTABLISHED),
        (200, "https://homer.sii.cl/errorp.html", REJECTED_HTML, AuthReason.CERTIFICATE_REJECTED),
        (429, "https://herculesr.sii.cl/cgi_AUT2000/CAutInicio.cgi", "busy", AuthReason.TRANSIENT_AUT2000),
        (503, "https://herculesr.sii.cl/cgi_AUT2000/CAutInicio.cgi", "down", AuthReason.TRANSIENT_AUT2000),
        (200, "https://homer.sii.cl/unexpected.html", "unknown response", AuthReason.TRANSIENT_AUT2000),
        (200, "https://palena.sii.cl/error", BLOCKED_HTML, AuthReason.REQUEST_BLOCKED),
    ],
)
def test_classifies_aut2000_response_by_observable_page_state(status, url, html, expected):
    assert classify_aut2000_response(response(status, url, html)).reason is expected


def test_sanitize_url_removes_every_sensitive_url_component():
    value = sanitize_url("https://user:secret@zeusr.sii.cl:443/path?referencia=secret#fragment")
    assert value == "https://zeusr.sii.cl:443/path"


def test_redirect_chain_is_complete_and_sanitized():
    redirect = response(
        302,
        "https://palena.sii.cl/start?token=secret",
        "",
    )
    final = httpx.Response(
        200,
        request=httpx.Request("GET", "https://zeusr.sii.cl/login?referencia=secret"),
        text=LOGIN_HTML,
        history=[redirect],
    )
    assert sanitized_redirect_chain(final) == (
        "https://palena.sii.cl/start -> https://zeusr.sii.cl/login"
    )


def test_sii_exception_defaults_to_empty_details():
    assert SiiException("CODE", "message").details == {}


def bridge_without_pfx() -> SiiRecipientClient:
    bridge = object.__new__(SiiRecipientClient)
    bridge.logs = []
    bridge.cert_file = None
    bridge.key_file = None
    return bridge


def test_certificate_post_can_authenticate_without_an_extra_probe():
    bridge = bridge_without_pfx()

    async def scenario():
        async def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "POST"
            return httpx.Response(200, request=request, text=LOOKUP_HTML)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            login = response(
                200,
                "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html?https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                LOGIN_HTML,
            )
            result = await bridge.authenticate_if_needed(
                client,
                login,
                "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                attempt=1,
            )
            assert "RUT_EMP" in result.text

    asyncio.run(scenario())


def test_explicit_certificate_rejection_is_not_marked_retryable():
    bridge = bridge_without_pfx()

    async def scenario():
        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, request=request, text=REJECTED_HTML)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            login = response(
                200,
                "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html?https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                LOGIN_HTML,
            )
            with pytest.raises(AuthenticationAttemptError) as raised:
                await bridge.authenticate_if_needed(
                    client,
                    login,
                    "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                    attempt=1,
                )
            assert raised.value.reason is AuthReason.CERTIFICATE_REJECTED
            assert raised.value.retryable is False

    asyncio.run(scenario())


def test_blocked_certificate_post_keeps_the_blocked_error_code():
    bridge = bridge_without_pfx()

    async def scenario():
        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, request=request, text=BLOCKED_HTML)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            login = response(
                200,
                "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html?https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                LOGIN_HTML,
            )
            with pytest.raises(SiiException) as raised:
                await bridge.authenticate_if_needed(
                    client,
                    login,
                    "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
                    attempt=1,
                )
            assert raised.value.code == "SII_RECIPIENT_REQUEST_BLOCKED"

    asyncio.run(scenario())


RESULT_HTML = """
<table><tr><td>Rut</td><td>78202703-4</td></tr>
<tr><td>Mail de contacto</td><td>receiver@example.cl</td></tr></table>
"""


def test_transient_login_loop_retries_once_with_a_fresh_client(monkeypatch):
    bridge = bridge_without_pfx()
    clients = []
    attempts = []

    def create_client():
        attempt = len(clients) + 1
        attempts.append(attempt)

        async def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if path == "/cvc_cgi/dte/ce_consulta_rut" and request.method == "GET":
                if attempt == 1:
                    return httpx.Response(
                        200,
                        request=request,
                        text=LOGIN_HTML,
                        headers={"set-cookie": "stale=secret-value; Domain=.sii.cl; Path=/"},
                    )
                return httpx.Response(200, request=request, text=LOGIN_HTML)
            if path == "/cgi_AUT2000/CAutInicio.cgi":
                if attempt == 1:
                    assert request.headers.get("cookie") == "stale=secret-value"
                    return httpx.Response(200, request=request, text=LOGIN_HTML)
                assert "stale" not in request.headers.get("cookie", "")
                return httpx.Response(200, request=request, text=LOOKUP_HTML)
            if path == "/cvc_cgi/dte/ce_consulta_rut" and request.method == "POST":
                return httpx.Response(200, request=request, text=RESULT_HTML)
            raise AssertionError(f"unexpected request: {request.method} {request.url}")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
        clients.append(client)
        return client

    monkeypatch.setattr(bridge, "_create_client", create_client)

    async def no_wait(_seconds):
        return None

    monkeypatch.setattr("src.sii.asyncio.sleep", no_wait)
    result = asyncio.run(bridge.lookup("78202703-4"))

    assert result["email"] == "receiver@example.cl"
    assert attempts == [1, 2]
    assert all(client.is_closed for client in clients)
    assert "secret-value" not in "\n".join(bridge.logs)
    trace = "\n".join(bridge.logs)
    assert "?" not in trace
    assert "SESSION_NOT_ESTABLISHED" in trace
    assert "auth_attempt=1" in trace


def test_explicit_rejection_stops_after_one_client(monkeypatch):
    bridge = bridge_without_pfx()
    created = 0

    def create_client():
        nonlocal created
        created += 1

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if request.url.path == "/cvc_cgi/dte/ce_consulta_rut":
                return httpx.Response(200, request=request, text=LOGIN_HTML)
            return httpx.Response(200, request=request, text=REJECTED_HTML)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    monkeypatch.setattr(bridge, "_create_client", create_client)

    with pytest.raises(SiiException) as raised:
        asyncio.run(bridge.lookup("78202703-4"))

    assert created == 1
    assert raised.value.code == "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED"
    assert raised.value.details == {
        "auth_reason": "CERTIFICATE_REJECTED",
        "attempts": "1",
        "final_url": "https://herculesr.sii.cl/cgi_AUT2000/CAutInicio.cgi",
    }


def test_two_session_failures_exhaust_exactly_two_clients(monkeypatch):
    bridge = bridge_without_pfx()
    created = 0

    def create_client():
        nonlocal created
        created += 1

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            return httpx.Response(200, request=request, text=LOGIN_HTML)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    monkeypatch.setattr(bridge, "_create_client", create_client)

    async def no_wait(_seconds):
        return None

    monkeypatch.setattr("src.sii.asyncio.sleep", no_wait)

    with pytest.raises(SiiException) as raised:
        asyncio.run(bridge.lookup("78202703-4"))

    assert created == 2
    assert raised.value.details["auth_reason"] == "SESSION_NOT_ESTABLISHED"
    assert raised.value.details["attempts"] == "2"


@pytest.mark.parametrize("exception_type", [httpx.ConnectError, httpx.ReadTimeout])
def test_transport_failure_during_authentication_retries_once(monkeypatch, exception_type):
    bridge = bridge_without_pfx()
    created = 0

    def create_client():
        nonlocal created
        created += 1
        attempt = created

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if attempt == 1:
                raise exception_type("temporary", request=request)
            if request.method == "GET":
                return httpx.Response(200, request=request, text=LOOKUP_HTML)
            return httpx.Response(200, request=request, text=RESULT_HTML)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    monkeypatch.setattr(bridge, "_create_client", create_client)

    async def no_wait(_seconds):
        return None

    monkeypatch.setattr("src.sii.asyncio.sleep", no_wait)
    result = asyncio.run(bridge.lookup("78202703-4"))

    assert created == 2
    assert result["email"] == "receiver@example.cl"


@pytest.mark.parametrize("exception_type", [httpx.TooManyRedirects, httpx.DecodingError])
def test_request_error_during_authentication_retries_with_a_fresh_client(
    monkeypatch,
    exception_type,
):
    bridge = bridge_without_pfx()
    clients = []
    backoffs = []

    def create_client():
        attempt = len(clients) + 1

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if attempt == 1:
                raise exception_type("temporary authentication failure", request=request)
            if request.method == "GET":
                return httpx.Response(200, request=request, text=LOOKUP_HTML)
            return httpx.Response(200, request=request, text=RESULT_HTML)

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=True,
        )
        clients.append(client)
        return client

    async def record_backoff(seconds):
        backoffs.append(seconds)

    monkeypatch.setattr(bridge, "_create_client", create_client)
    monkeypatch.setattr("src.sii.asyncio.sleep", record_backoff)

    result = asyncio.run(bridge.lookup("78202703-4"))

    assert result["email"] == "receiver@example.cl"
    assert len(clients) == 2
    assert clients[0] is not clients[1]
    assert all(client.is_closed for client in clients)
    assert backoffs == [0.5]


@pytest.mark.parametrize("exception_type", [httpx.TooManyRedirects, httpx.DecodingError])
def test_repeated_request_error_returns_compatible_authentication_error(
    monkeypatch,
    exception_type,
):
    bridge = bridge_without_pfx()
    clients = []
    backoffs = []

    def create_client():
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            raise exception_type("temporary authentication failure", request=request)

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=True,
        )
        clients.append(client)
        return client

    async def record_backoff(seconds):
        backoffs.append(seconds)

    monkeypatch.setattr(bridge, "_create_client", create_client)
    monkeypatch.setattr("src.sii.asyncio.sleep", record_backoff)

    with pytest.raises(SiiException) as raised:
        asyncio.run(bridge.lookup("78202703-4"))

    assert len(clients) == 2
    assert clients[0] is not clients[1]
    assert all(client.is_closed for client in clients)
    assert backoffs == [0.5]
    assert raised.value.code == "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED"
    assert raised.value.details == {
        "auth_reason": "TRANSIENT_AUT2000",
        "attempts": "2",
        "final_url": "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut",
    }


def test_blocked_entry_stops_coordinator_without_retry_or_backoff(monkeypatch):
    bridge = bridge_without_pfx()
    clients = []
    backoffs = []

    def create_client():
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            return httpx.Response(200, request=request, text=BLOCKED_HTML)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    async def record_backoff(seconds):
        backoffs.append(seconds)

    monkeypatch.setattr(bridge, "_create_client", create_client)
    monkeypatch.setattr("src.sii.asyncio.sleep", record_backoff)

    with pytest.raises(SiiException) as raised:
        asyncio.run(bridge.lookup("78202703-4"))

    assert raised.value.code == "SII_RECIPIENT_REQUEST_BLOCKED"
    assert len(clients) == 1
    assert clients[0].is_closed
    assert backoffs == []


def test_submit_lookup_connect_error_does_not_retry_authentication(monkeypatch):
    bridge = bridge_without_pfx()
    clients = []
    backoffs = []

    def create_client():
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if request.method == "GET":
                return httpx.Response(200, request=request, text=LOOKUP_HTML)
            raise httpx.ConnectError("lookup submission failed", request=request)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        clients.append(client)
        return client

    async def record_backoff(seconds):
        backoffs.append(seconds)

    monkeypatch.setattr(bridge, "_create_client", create_client)
    monkeypatch.setattr("src.sii.asyncio.sleep", record_backoff)

    with pytest.raises(httpx.ConnectError, match="lookup submission failed"):
        asyncio.run(bridge.lookup("78202703-4"))

    assert len(clients) == 1
    assert clients[0].is_closed
    assert backoffs == []


@pytest.mark.parametrize("retryable_status", [429, 503])
def test_retryable_aut2000_status_retries_once(monkeypatch, retryable_status):
    bridge = bridge_without_pfx()
    created = 0

    def create_client():
        nonlocal created
        created += 1
        attempt = created

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.sii.cl":
                return httpx.Response(200, request=request, text="ok")
            if request.url.path == "/cvc_cgi/dte/ce_consulta_rut" and request.method == "GET":
                return httpx.Response(200, request=request, text=LOGIN_HTML)
            if request.url.path == "/cgi_AUT2000/CAutInicio.cgi" and attempt == 1:
                return httpx.Response(retryable_status, request=request, text="temporary")
            if request.url.path == "/cgi_AUT2000/CAutInicio.cgi":
                return httpx.Response(200, request=request, text=LOOKUP_HTML)
            return httpx.Response(200, request=request, text=RESULT_HTML)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    monkeypatch.setattr(bridge, "_create_client", create_client)

    async def no_wait(_seconds):
        return None

    monkeypatch.setattr("src.sii.asyncio.sleep", no_wait)
    result = asyncio.run(bridge.lookup("78202703-4"))

    assert created == 2
    assert result["email"] == "receiver@example.cl"
