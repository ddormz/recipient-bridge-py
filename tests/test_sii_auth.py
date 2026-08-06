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
