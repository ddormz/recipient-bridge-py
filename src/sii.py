import asyncio
import base64
import hashlib
import os
import re
import ssl
import tempfile
import urllib.parse
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Tuple

import httpx
from bs4 import BeautifulSoup
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from src.config import settings

CERT_AUTH_URL = "https://herculesr.sii.cl/cgi_AUT2000/CAutInicio.cgi"
MAX_AUTH_ATTEMPTS = 2
AUTH_RETRY_BACKOFF_SECONDS = 0.5
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)


class AuthReason(str, Enum):
    AUTHENTICATED = "AUTHENTICATED"
    CERTIFICATE_REJECTED = "CERTIFICATE_REJECTED"
    TRANSIENT_AUT2000 = "TRANSIENT_AUT2000"
    SESSION_NOT_ESTABLISHED = "SESSION_NOT_ESTABLISHED"
    REQUEST_BLOCKED = "REQUEST_BLOCKED"


@dataclass(frozen=True)
class AuthClassification:
    reason: AuthReason
    final_url: str


class AuthenticationAttemptError(Exception):
    def __init__(self, reason: AuthReason, final_url: str):
        super().__init__(reason.value)
        self.reason = reason
        self.final_url = sanitize_url(final_url)

    @property
    def retryable(self) -> bool:
        return self.reason in {
            AuthReason.TRANSIENT_AUT2000,
            AuthReason.SESSION_NOT_ESTABLISHED,
        }


class SiiException(Exception):
    def __init__(self, code: str, message: str, details: Optional[Dict[str, str]] = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.details = details or {}


def sanitize_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(str(url))
    hostname = parsed.hostname or ""
    host = f"[{hostname}]" if ":" in hostname else hostname
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def sanitized_redirect_chain(response: httpx.Response) -> str:
    return " -> ".join(sanitize_url(str(item.url)) for item in [*response.history, response])


def is_recipient_lookup_page(html_body: str) -> bool:
    soup = BeautifulSoup(html_body or "", "lxml")
    names = {element.get("name") for element in soup.find_all(["input", "select", "textarea"])}
    return {"RUT_EMP", "DV_EMP"}.issubset(names)


def clean_rut(rut: str) -> Tuple[str, str]:
    cleaned = re.sub(r"[^0-9kK]", "", rut or "")
    if len(cleaned) < 2:
        raise ValueError(f"Invalid RUT format: {rut}")
    return cleaned[:-1], cleaned[-1].upper()


def format_rut(rut: str) -> str:
    body, dv = clean_rut(rut)
    return f"{body}-{dv}"


def normalize_label(value: str) -> str:
    value = re.sub(r"\s+", " ", value or "").strip().lower()
    replacements = {
        "á": "a",
        "é": "e",
        "í": "i",
        "ó": "o",
        "ú": "u",
        "ñ": "n",
    }
    for src, dst in replacements.items():
        value = value.replace(src, dst)
    return value


def is_blocked_sii_page(html_body: str) -> bool:
    lowered = html_body.lower()
    return "requested url was rejected" in lowered or "support id" in lowered or "imperva" in lowered or "incapsula" in lowered


def extract_support_id(html_body: str) -> Optional[str]:
    match = re.search(r"Support ID:\s*([0-9a-zA-Z\-]+)", html_body, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    match = re.search(r"(?:ID|supportId)\s*[:=]\s*([0-9]{6,})", html_body, re.IGNORECASE)
    return match.group(1).strip() if match else None


def is_certificate_auth_page(url: str, html_body: str) -> bool:
    url_str = str(url)
    if "cgi_AUT2000/CAutInicio.cgi" in url_str or "InicioAutenticacion/IngresoCertificado" in url_str:
        return True
    text_lower = html_body.lower()
    has_auth_kw = any(x in text_lower for x in ["ingresocertificado", "certificado digital", "autenticacion", "autenticación"])
    has_ref_input = "name=\"referencia\"" in text_lower or "name='referencia'" in text_lower
    return has_auth_kw and has_ref_input


def extract_login_reference(current_url: str, html_body: str, fallback: Optional[str] = None) -> str:
    parsed_url = urllib.parse.urlparse(str(current_url))
    raw_query = parsed_url.query or ""
    if raw_query.startswith("http"):
        return urllib.parse.unquote(raw_query)

    query_params = urllib.parse.parse_qs(raw_query)
    reference = query_params.get("referencia", [""])[0].strip()
    if reference:
        return urllib.parse.unquote(reference)

    patterns = [
        r'name=["\']referencia["\']\s+[^>]*value=["\']([^"\']+)["\']',
        r'value=["\']([^"\']+)["\']\s+[^>]*name=["\']referencia["\']',
        r'referencia\s*=\s*["\']([^"\']+)["\']',
    ]
    for pattern in patterns:
        match = re.search(pattern, html_body, re.IGNORECASE)
        if match and match.group(1).strip():
            return urllib.parse.unquote(match.group(1).strip())

    if fallback:
        return fallback
    raise SiiException("SII_RECIPIENT_AUTH_REFERENCE_MISSING", "Could not extract AUT2000 reference from login page.")


def compact_page_excerpt(html_body: str, max_len: int = 260) -> str:
    soup = BeautifulSoup(html_body or "", "lxml")
    for tag in soup(["script", "style"]):
        tag.decompose()
    text = " ".join(soup.get_text(" ", strip=True).split())
    return text[:max_len]


CERTIFICATE_REJECTION_MARKERS = (
    "certificado digital invalido",
    "certificado digital inválido",
    "certificado digital que usted ha seleccionado para identificarse fue revocado",
    "certificado digital que usted ha seleccionado para identificarse se encuentra vencido",
    "el que ingreso se encuentra vencido",
    "el que ingresó se encuentra vencido",
    "debe autenticarse con clave tributaria",
)


def classify_aut2000_response(response: httpx.Response) -> AuthClassification:
    final_url = sanitize_url(str(response.url))
    chain = [*response.history, response]
    if any(is_blocked_sii_page(item.text) for item in chain):
        return AuthClassification(AuthReason.REQUEST_BLOCKED, final_url)
    if any(item.status_code == 429 or item.status_code >= 500 for item in chain):
        return AuthClassification(AuthReason.TRANSIENT_AUT2000, final_url)
    visible_texts = [normalize_label(compact_page_excerpt(item.text, max_len=2000)) for item in chain]
    if any(
        normalize_label(marker) in visible_text
        for visible_text in visible_texts
        for marker in CERTIFICATE_REJECTION_MARKERS
    ):
        return AuthClassification(AuthReason.CERTIFICATE_REJECTED, final_url)
    if is_recipient_lookup_page(response.text):
        return AuthClassification(AuthReason.AUTHENTICATED, final_url)
    if is_certificate_auth_page(str(response.url), response.text):
        return AuthClassification(AuthReason.SESSION_NOT_ESTABLISHED, final_url)
    return AuthClassification(AuthReason.TRANSIENT_AUT2000, final_url)


def parse_recipient_table(html_body: str) -> Dict[str, str]:
    soup = BeautifulSoup(html_body, "lxml")
    data: Dict[str, str] = {}
    for row in soup.find_all("tr"):
        cells = row.find_all("td")
        if len(cells) < 2:
            continue
        label = " ".join(cells[0].get_text(" ", strip=True).split())
        value = " ".join(cells[1].get_text(" ", strip=True).split())
        normalized = normalize_label(label)
        if not normalized or not value:
            continue
        if normalized == "rut":
            data["rut"] = value
        elif "razon social" in normalized or "nombres" in normalized:
            data["razon_social"] = value
        elif "fecha resolucion" in normalized:
            data["fecha_resolucion"] = value
        elif "resolucion" in normalized and ("n" in normalized or "numero" in normalized):
            data["numero_resolucion"] = value
        elif "mail" in normalized or "correo" in normalized:
            data["email"] = value.lower()

    if "email" not in data:
        candidates = EMAIL_RE.findall(html_body)
        if candidates:
            data["email"] = candidates[0].lower()
    return data


class SiiRecipientClient:
    def __init__(self, pfx_base64: str, pfx_password: str, environment: str = "palena"):
        self.pfx_base64 = pfx_base64
        self.pfx_password = pfx_password
        self.environment = environment
        self.logs: List[str] = []
        self.cert_file = None
        self.key_file = None
        self._extract_credentials()

    def log(self, msg: str):
        print(msg)
        self.logs.append(msg)

    def _extract_credentials(self):
        try:
            pfx_data = base64.b64decode(self.pfx_base64)
            private_key, certificate, additional_certificates = pkcs12.load_key_and_certificates(
                pfx_data,
                self.pfx_password.encode("utf-8"),
            )
            if not private_key or not certificate:
                raise ValueError("Could not extract private key or certificate from PFX")

            pem_key = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pem_cert = certificate.public_bytes(serialization.Encoding.PEM)
            if additional_certificates:
                for add_cert in additional_certificates:
                    if add_cert:
                        pem_cert += b"\n" + add_cert.public_bytes(serialization.Encoding.PEM)

            self.cert_file = tempfile.NamedTemporaryFile(delete=False, suffix=".crt")
            self.key_file = tempfile.NamedTemporaryFile(delete=False, suffix=".key")
            self.cert_file.write(pem_cert)
            self.key_file.write(pem_key)
            self.cert_file.close()
            self.key_file.close()
            self.cert_path = self.cert_file.name
            self.key_path = self.key_file.name
        except Exception as exc:
            self.cleanup()
            raise SiiException("SII_RECIPIENT_PFX_DECRYPTION_FAILED", f"Failed to parse digital certificate: {exc}")

    def cleanup(self):
        for handle in [self.cert_file, self.key_file]:
            if handle and os.path.exists(handle.name):
                try:
                    os.unlink(handle.name)
                except Exception:
                    pass

    def __del__(self):
        self.cleanup()

    def _create_client(self) -> httpx.AsyncClient:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "es-CL,es;q=0.9,en;q=0.8",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
        ssl_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        ssl_context.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)
        transport = httpx.AsyncHTTPTransport(verify=ssl_context)
        return httpx.AsyncClient(
            transport=transport,
            headers=headers,
            follow_redirects=True,
            timeout=float(settings.SII_TIMEOUT),
        )

    async def warmup(self, client: httpx.AsyncClient):
        try:
            await client.get("https://www.sii.cl/")
            await client.get("https://www.sii.cl/servicios_online/1039-.html", headers={"Referer": "https://www.sii.cl/"})
        except Exception:
            pass

    async def authenticate_if_needed(
        self,
        client: httpx.AsyncClient,
        response: httpx.Response,
        entry_url: str,
        attempt: int,
    ) -> httpx.Response:
        self.log(
            f"[recipient-bridge] auth_attempt={attempt} phase=entry "
            f"status={response.status_code} redirects={sanitized_redirect_chain(response)}"
        )
        if is_blocked_sii_page(response.text):
            support_id = extract_support_id(response.text)
            raise SiiException(
                "SII_RECIPIENT_REQUEST_BLOCKED",
                f"SII blocked authentication entry. Support ID: {support_id or 'unknown'}",
            )
        if is_recipient_lookup_page(response.text):
            return response
        if not is_certificate_auth_page(str(response.url), response.text):
            raise AuthenticationAttemptError(AuthReason.TRANSIENT_AUT2000, str(response.url))

        reference = extract_login_reference(str(response.url), response.text, fallback=entry_url)
        login_url = f"{CERT_AUTH_URL}?{reference}"
        login_response = await client.post(
            login_url,
            data={"referencia": reference},
            headers={"Referer": str(response.url)},
        )
        classification = classify_aut2000_response(login_response)
        self.log(
            f"[recipient-bridge] auth_attempt={attempt} phase=certificate_post "
            f"status={login_response.status_code} redirects={sanitized_redirect_chain(login_response)} "
            f"outcome={classification.reason.value}"
        )
        if classification.reason is AuthReason.REQUEST_BLOCKED:
            support_id = extract_support_id(login_response.text)
            raise SiiException(
                "SII_RECIPIENT_REQUEST_BLOCKED",
                f"SII blocked certificate authentication. Support ID: {support_id or 'unknown'}",
            )
        if classification.reason is AuthReason.CERTIFICATE_REJECTED:
            raise AuthenticationAttemptError(classification.reason, classification.final_url)
        if classification.reason is AuthReason.AUTHENTICATED:
            return login_response
        if classification.reason is AuthReason.TRANSIENT_AUT2000:
            raise AuthenticationAttemptError(classification.reason, classification.final_url)

        probe = await client.get(entry_url, headers={"Referer": str(login_response.url)})
        probe_classification = classify_aut2000_response(probe)
        self.log(
            f"[recipient-bridge] auth_attempt={attempt} phase=session_probe "
            f"status={probe.status_code} redirects={sanitized_redirect_chain(probe)} "
            f"outcome={probe_classification.reason.value}"
        )
        if probe_classification.reason is AuthReason.REQUEST_BLOCKED:
            support_id = extract_support_id(probe.text)
            raise SiiException(
                "SII_RECIPIENT_REQUEST_BLOCKED",
                f"SII blocked authentication verification. Support ID: {support_id or 'unknown'}",
            )
        if probe_classification.reason is AuthReason.AUTHENTICATED:
            return probe
        raise AuthenticationAttemptError(probe_classification.reason, probe_classification.final_url)

    async def _submit_lookup(
        self,
        client: httpx.AsyncClient,
        response: httpx.Response,
        rut_body: str,
        rut_dv: str,
        normalized_rut: str,
    ) -> Dict[str, Optional[str]]:
        if is_blocked_sii_page(response.text):
            support_id = extract_support_id(response.text)
            raise SiiException(
                "SII_RECIPIENT_REQUEST_BLOCKED",
                f"SII blocked the lookup page. Support ID: {support_id or 'unknown'}",
            )

        soup = BeautifulSoup(response.text, "lxml")
        form = soup.find("form")
        fields = {}
        if form:
            for input_el in form.find_all(["input", "select", "textarea"]):
                name = input_el.get("name")
                if name:
                    fields[name] = input_el.get("value", "")
            action = form.get("action") or settings.SII_LOOKUP_URL
            method = (form.get("method") or "POST").upper()
        else:
            action = settings.SII_LOOKUP_URL
            method = "POST"

        fields["RUT_EMP"] = rut_body
        fields["DV_EMP"] = rut_dv
        fields["ACEPTAR"] = fields.get("ACEPTAR") or "Consultar"
        action_url = urllib.parse.urljoin(str(response.url), action)
        self.log(f"[recipient-bridge] Submitting lookup form to {sanitize_url(action_url)}.")

        if method == "GET":
            result = await client.get(action_url, params=fields, headers={"Referer": str(response.url)})
        else:
            result = await client.post(action_url, data=fields, headers={"Referer": str(response.url)})

        if is_blocked_sii_page(result.text):
            support_id = extract_support_id(result.text)
            raise SiiException(
                "SII_RECIPIENT_REQUEST_BLOCKED",
                f"SII blocked the lookup result. Support ID: {support_id or 'unknown'}",
            )

        details = parse_recipient_table(result.text)
        details["raw_hash"] = hashlib.sha256(result.text.encode("utf-8", errors="replace")).hexdigest()
        details.setdefault("rut", normalized_rut)
        if details.get("email"):
            self.log(f"[recipient-bridge] Mailbox found for {normalized_rut}: {details['email']}.")
        else:
            self.log(f"[recipient-bridge] Mailbox not found for {normalized_rut}.")
        return details

    async def lookup(self, recipient_rut: str) -> Dict[str, Optional[str]]:
        rut_body, rut_dv = clean_rut(recipient_rut)
        normalized_rut = f"{rut_body}-{rut_dv}"
        entry_url = settings.SII_LOOKUP_URL
        self.log(f"[recipient-bridge] Looking up recipient mailbox for {normalized_rut}.")

        for attempt in range(1, MAX_AUTH_ATTEMPTS + 1):
            try:
                async with self._create_client() as client:
                    try:
                        await self.warmup(client)
                        entry_response = await client.get(
                            entry_url,
                            headers={"Referer": "https://www.sii.cl/"},
                        )
                        authenticated_response = await self.authenticate_if_needed(
                            client,
                            entry_response,
                            entry_url,
                            attempt,
                        )
                    except (httpx.TimeoutException, httpx.TransportError) as exc:
                        self.log(
                            f"[recipient-bridge] auth_attempt={attempt} "
                            f"outcome={AuthReason.TRANSIENT_AUT2000.value} "
                            f"transport={type(exc).__name__}"
                        )
                        raise AuthenticationAttemptError(AuthReason.TRANSIENT_AUT2000, entry_url) from exc

                    return await self._submit_lookup(
                        client,
                        authenticated_response,
                        rut_body,
                        rut_dv,
                        normalized_rut,
                    )
            except AuthenticationAttemptError as exc:
                self.log(
                    f"[recipient-bridge] auth_attempt={attempt} outcome={exc.reason.value} "
                    f"url={exc.final_url}"
                )
                if not exc.retryable or attempt == MAX_AUTH_ATTEMPTS:
                    raise SiiException(
                        "SII_RECIPIENT_CERTIFICATE_AUTH_FAILED",
                        "AUT2000 certificate authentication failed.",
                        details={
                            "auth_reason": exc.reason.value,
                            "attempts": str(attempt),
                            "final_url": exc.final_url,
                        },
                    ) from exc
                await asyncio.sleep(AUTH_RETRY_BACKOFF_SECONDS)

        raise RuntimeError("authentication attempt loop exhausted unexpectedly")
