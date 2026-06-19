# Recipient Bridge Python

Microservicio interno para consultar la casilla de intercambio del receptor en el portal SII.

El SII no expone una API JSON formal para esta consulta. Este servicio encapsula la navegación HTTP autenticada con certificado cliente contra:

```txt
https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut
```

## Ejecutar local

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python runner.py
```

## Endpoint

```http
POST /api/v1/recipients/lookup
Authorization: Bearer <API_BEARER_TOKEN>
Content-Type: application/json
```

Payload:

```json
{
  "pfx_base64": "...",
  "pfx_password": "...",
  "recipient_rut": "78202703-4",
  "environment": "palena"
}
```

Respuesta `FOUND`:

```json
{
  "success": true,
  "status": "FOUND",
  "rut": "78202703-4",
  "email": "intercambiodte@intelly.cl",
  "razon_social": "INTELLY SPA"
}
```

## Configuración IntellyDTE

```env
SII_RECIPIENT_BRIDGE_ENABLED=true
SII_RECIPIENT_BRIDGE_URL=http://localhost:8010
SII_RECIPIENT_BRIDGE_TOKEN=super-secret-recipient-bridge-token
SII_RECIPIENT_BRIDGE_MTLS_ENABLED=false
```

Mantén `SII_INTERCAMBIO_LOOKUP_ENABLED=true`; ese flag controla si IntellyDTE intenta resolver casillas. El bridge controla cómo se consulta SII.

