import os
import ssl
import uvicorn

from src.config import settings


def start_server():
    if settings.MTLS_ENABLED:
        print("--------------------------------------------------")
        print("Starting Recipient Bridge Python microservice with mTLS...")
        print(f"Host: {settings.HOST}")
        print(f"Port: {settings.PORT}")
        print(f"CA Cert: {settings.CA_CERT_PATH}")
        print(f"Server Cert: {settings.SERVER_CERT_PATH}")
        print(f"Server Key: {settings.SERVER_KEY_PATH}")
        print("Client Certificate Verification: REQUIRED")
        print("--------------------------------------------------")

        for name, path in [
            ("CA Cert", settings.CA_CERT_PATH),
            ("Server Cert", settings.SERVER_CERT_PATH),
            ("Server Key", settings.SERVER_KEY_PATH),
        ]:
            if not os.path.exists(path):
                print(f"CRITICAL ERROR: {name} file not found at: {path}")
                return

        uvicorn.run(
            "src.main:app",
            host=settings.HOST,
            port=settings.PORT,
            ssl_keyfile=settings.SERVER_KEY_PATH,
            ssl_certfile=settings.SERVER_CERT_PATH,
            ssl_ca_certs=settings.CA_CERT_PATH,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
        )
        return

    print("--------------------------------------------------")
    print("Starting Recipient Bridge Python microservice (HTTP internal)...")
    print(f"Host: {settings.HOST}")
    print(f"Port: {settings.PORT}")
    print("mTLS: DISABLED (internal network, Bearer token auth)")
    print("--------------------------------------------------")
    uvicorn.run("src.main:app", host=settings.HOST, port=settings.PORT)


if __name__ == "__main__":
    start_server()

