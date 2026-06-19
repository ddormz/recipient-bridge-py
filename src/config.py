import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


def _bool_env(key: str, default: bool) -> bool:
    val = os.getenv(key, "").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


class Settings:
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8010"))
    API_BEARER_TOKEN: str = os.getenv("API_BEARER_TOKEN", "super-secret-recipient-bridge-token")

    MTLS_ENABLED: bool = _bool_env("MTLS_ENABLED", False)
    CA_CERT_PATH: str = os.getenv("CA_CERT_PATH", str(BASE_DIR / "certs" / "ca.crt"))
    SERVER_CERT_PATH: str = os.getenv("SERVER_CERT_PATH", str(BASE_DIR / "certs" / "server.crt"))
    SERVER_KEY_PATH: str = os.getenv("SERVER_KEY_PATH", str(BASE_DIR / "certs" / "server.key"))

    SII_TIMEOUT: int = int(os.getenv("SII_TIMEOUT", "45"))
    SII_LOOKUP_URL: str = os.getenv("SII_LOOKUP_URL", "https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut")


settings = Settings()

