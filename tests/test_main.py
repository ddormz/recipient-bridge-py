from fastapi.testclient import TestClient

from src.config import settings
from src.main import app
from src.sii import clean_rut, parse_recipient_table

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
