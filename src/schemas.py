from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class RecipientLookupRequest(BaseModel):
    pfx_base64: str = Field(..., description="Base64 encoded PFX/P12 digital certificate")
    pfx_password: str = Field(..., description="PFX/P12 digital certificate password")
    recipient_rut: str = Field(..., description="RUT to query in SII recipient mailbox directory")
    environment: str = Field("palena", description="SII environment. Recipient lookup is normally 'palena'")


class RecipientLookupResponse(BaseModel):
    success: bool
    status: str = Field(..., description="FOUND, NOT_FOUND or ERROR")
    rut: str
    email: Optional[str] = None
    razon_social: Optional[str] = None
    numero_resolucion: Optional[str] = None
    fecha_resolucion: Optional[str] = None
    raw_hash: Optional[str] = None
    error_code: Optional[str] = None
    message: str
    trace: Optional[List[str]] = None
    details: Optional[Dict[str, str]] = None

