import uvicorn
from fastapi import Depends, FastAPI

from src.auth import verify_token
from src.config import settings
from src.schemas import RecipientLookupRequest, RecipientLookupResponse
from src.sii import SiiException, SiiRecipientClient, format_rut, sanitize_url

app = FastAPI(
    title="Recipient Mailbox Bridge Python Microservice",
    description="Internal microservice for querying SII DTE recipient mailbox/contact email using client certificate authentication.",
    version="1.0.0",
)


def safe_error_details(exc: SiiException):
    if exc.code != "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED":
        return None

    details = {
        key: exc.details[key]
        for key in ("auth_reason", "attempts", "final_url")
        if key in exc.details
    }
    if "final_url" in details:
        details["final_url"] = sanitize_url(details["final_url"])
    return details or None


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "recipient-bridge-py"}


@app.post(
    "/api/v1/recipients/lookup",
    response_model=RecipientLookupResponse,
    dependencies=[Depends(verify_token)],
    summary="Query the SII recipient mailbox/contact email by RUT",
)
async def lookup_recipient(request: RecipientLookupRequest):
    client = None
    normalized_rut = format_rut(request.recipient_rut)
    try:
        client = SiiRecipientClient(
            pfx_base64=request.pfx_base64,
            pfx_password=request.pfx_password,
            environment=request.environment,
        )
        details = await client.lookup(request.recipient_rut)
        email = details.get("email")
        return RecipientLookupResponse(
            success=True,
            status="FOUND" if email else "NOT_FOUND",
            rut=details.get("rut") or normalized_rut,
            email=email,
            razon_social=details.get("razon_social"),
            numero_resolucion=details.get("numero_resolucion"),
            fecha_resolucion=details.get("fecha_resolucion"),
            raw_hash=details.get("raw_hash"),
            message="Recipient mailbox found" if email else "Recipient mailbox not found in SII response",
            trace=client.logs,
            details={key: value for key, value in details.items() if value is not None},
        )
    except SiiException as exc:
        return RecipientLookupResponse(
            success=False,
            status="ERROR",
            rut=normalized_rut,
            error_code=exc.code,
            message=exc.message,
            trace=client.logs if client else [],
            details=safe_error_details(exc),
        )
    except Exception as exc:
        return RecipientLookupResponse(
            success=False,
            status="ERROR",
            rut=normalized_rut,
            error_code="SII_RECIPIENT_UNEXPECTED_ERROR",
            message=f"Unexpected error: {exc}",
            trace=client.logs if client else [],
        )


if __name__ == "__main__":
    uvicorn.run("src.main:app", host=settings.HOST, port=settings.PORT, reload=True)
