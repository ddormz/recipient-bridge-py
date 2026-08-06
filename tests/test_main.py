from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from src.config import settings
from src.main import app
from src.sii import SiiException, clean_rut, parse_recipient_table

client = TestClient(app)


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "recipient-bridge-py"}


def test_unauthorized_lookup():
    response = client.post(
        "/api/v1/recipients/lookup",
        json={"pfx_base64": "invalid", "pfx_password": "x", "recipient_rut": "78202703-4"},
    )
    assert response.status_code == 401


def test_invalid_token_lookup():
    response = client.post(
        "/api/v1/recipients/lookup",
        json={"pfx_base64": "invalid", "pfx_password": "x", "recipient_rut": "78202703-4"},
        headers={"Authorization": "Bearer bad-token"},
    )
    assert response.status_code == 401


def test_valid_token_invalid_pfx():
    response = client.post(
        "/api/v1/recipients/lookup",
        json={"pfx_base64": "aW52YWxpZA==", "pfx_password": "x", "recipient_rut": "78202703-4"},
        headers={"Authorization": f"Bearer {settings.API_BEARER_TOKEN}"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is False
    assert payload["status"] == "ERROR"
    assert payload["error_code"] == "SII_RECIPIENT_PFX_DECRYPTION_FAILED"


def test_lookup_propagates_compatible_authentication_error_details():
    error = SiiException(
        "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED",
        "AUT2000 certificate authentication failed.",
        details={
            "auth_reason": "SESSION_NOT_ESTABLISHED",
            "attempts": "2",
            "final_url": "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html",
        },
    )
    with patch("src.main.SiiRecipientClient") as client_class:
        client_class.return_value.lookup = AsyncMock(side_effect=error)
        client_class.return_value.logs = [
            "[recipient-bridge] auth_attempt=2 outcome=SESSION_NOT_ESTABLISHED"
        ]
        response = client.post(
            "/api/v1/recipients/lookup",
            json={
                "pfx_base64": "ignored-by-patched-client",
                "pfx_password": "not-returned",
                "recipient_rut": "78202703-4",
            },
            headers={"Authorization": f"Bearer {settings.API_BEARER_TOKEN}"},
        )

    payload = response.json()
    assert payload["error_code"] == "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED"
    assert payload["details"] == {
        "auth_reason": "SESSION_NOT_ESTABLISHED",
        "attempts": "2",
        "final_url": "https://zeusr.sii.cl/AUT2000/InicioAutenticacion/IngresoCertificado.html",
    }
    serialized = response.text
    assert "not-returned" not in serialized
    assert "ignored-by-patched-client" not in serialized


def test_lookup_filters_and_sanitizes_authentication_error_details():
    error = SiiException(
        "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED",
        "AUT2000 certificate authentication failed.",
        details={
            "auth_reason": "SESSION_NOT_ESTABLISHED",
            "attempts": "2",
            "final_url": "https://user:secret@zeusr.sii.cl/AUT2000?referencia=secret#fragment",
            "cookie": "session=secret-cookie",
            "pfx_base64": "secret-pfx-base64",
            "pfx_password": "secret-password",
            "clave": "secret-clave",
            "certificate_html": "<input value='secret-certificate'>",
        },
    )
    with patch("src.main.SiiRecipientClient") as client_class:
        client_class.return_value.lookup = AsyncMock(side_effect=error)
        client_class.return_value.logs = []
        response = client.post(
            "/api/v1/recipients/lookup",
            json={
                "pfx_base64": "ignored-by-patched-client",
                "pfx_password": "not-returned",
                "recipient_rut": "78202703-4",
            },
            headers={"Authorization": f"Bearer {settings.API_BEARER_TOKEN}"},
        )

    payload = response.json()
    assert payload["error_code"] == "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED"
    assert payload["details"] == {
        "auth_reason": "SESSION_NOT_ESTABLISHED",
        "attempts": "2",
        "final_url": "https://zeusr.sii.cl/AUT2000",
    }
    serialized = response.text
    assert "secret-cookie" not in serialized
    assert "secret-pfx-base64" not in serialized
    assert "secret-password" not in serialized
    assert "secret-clave" not in serialized
    assert "secret-certificate" not in serialized
    assert "referencia=secret" not in serialized


def test_lookup_does_not_propagate_details_for_other_error_codes():
    error = SiiException(
        "SII_RECIPIENT_REQUEST_BLOCKED",
        "SII blocked the request.",
        details={"cookie": "session=secret-cookie"},
    )
    with patch("src.main.SiiRecipientClient") as client_class:
        client_class.return_value.lookup = AsyncMock(side_effect=error)
        client_class.return_value.logs = []
        response = client.post(
            "/api/v1/recipients/lookup",
            json={
                "pfx_base64": "ignored-by-patched-client",
                "pfx_password": "not-returned",
                "recipient_rut": "78202703-4",
            },
            headers={"Authorization": f"Bearer {settings.API_BEARER_TOKEN}"},
        )

    assert response.json()["details"] is None
    assert "secret-cookie" not in response.text


def test_clean_rut():
    assert clean_rut("78.202.703-4") == ("78202703", "4")
    assert clean_rut("10.127.442-k") == ("10127442", "K")


def test_parse_recipient_table():
    html = """
    <tbody><tr>
       <td width="200" align="left"><font class="texto">&nbsp;   Rut</font></td>
       <td width="400" align="left"><font class="texto">&nbsp;   78202703-4</font></td></tr><tr>
       <td width="200" align="left"><font class="texto">&nbsp;  Razon Social/Nombres</font></td>
       <td width="400" align="left"><font class="texto">&nbsp;  INTELLY SPA</font></td></tr><tr>
       <td width="200" align="left"><font class="texto">&nbsp;  N Resolucion</font></td>
       <td width="400" align="left"><font class="texto">&nbsp;  80</font></td></tr><tr>
       <td width="200" align="left"><font class="texto">&nbsp;  Fecha Resolucion</font></td>
       <td width="400" align="left"><font class="texto">&nbsp;  22-08-2014</font></td></tr><tr>
       <td width="200" align="left"><font class="texto">&nbsp;  Mail de contacto</font></td>
       <td width="400" align="left"><font class="texto">&nbsp;  intercambiodte@intelly.cl</font></td></tr>
    </tbody>
    """
    assert parse_recipient_table(html) == {
        "rut": "78202703-4",
        "razon_social": "INTELLY SPA",
        "numero_resolucion": "80",
        "fecha_resolucion": "22-08-2014",
        "email": "intercambiodte@intelly.cl",
    }
