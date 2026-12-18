from pathlib import Path
import os

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / ".netsec" / "netsec.db"
DEFAULT_DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
DEFAULT_DATABASE_URL = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"


class Settings:
    app_name: str = "NETSEC API"
    app_version: str = "0.6.0"
    frontend_origin: str = os.getenv("NETSEC_FRONTEND_ORIGIN", "http://localhost:5173")
    database_url: str = os.getenv("NETSEC_DATABASE_URL") or DEFAULT_DATABASE_URL
    tls_cert_file: Path = Path(
        os.getenv(
            "NETSEC_TLS_CERT_FILE",
            str(PROJECT_ROOT / ".netsec" / "certs" / "localhost-cert.pem"),
        )
    )
    tls_key_file: Path = Path(
        os.getenv(
            "NETSEC_TLS_KEY_FILE",
            str(PROJECT_ROOT / ".netsec" / "certs" / "localhost-key.pem"),
        )
    )
    tls_port: int = int(os.getenv("NETSEC_TLS_PORT", "8443"))


settings = Settings()
