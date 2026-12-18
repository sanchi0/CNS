import os
import shutil
import subprocess
from pathlib import Path

from app.core.settings import settings


class OpenSSLUnavailableError(RuntimeError):
    pass


class CertificateExistsError(RuntimeError):
    pass


class CertificateGenerationError(RuntimeError):
    pass


def _resolve_openssl_path() -> str:
    configured_path = os.getenv("NETSEC_OPENSSL_PATH")
    if configured_path:
        if not Path(configured_path).is_file():
            raise OpenSSLUnavailableError(
                "NETSEC_OPENSSL_PATH does not point to an existing OpenSSL executable."
            )
        return configured_path

    executable = shutil.which("openssl")
    if executable is None:
        raise OpenSSLUnavailableError(
            "OpenSSL was not found. Install OpenSSL or set NETSEC_OPENSSL_PATH."
        )
    return executable


def _resolve_openssl_config(openssl_path: str) -> Path:
    configured_path = os.getenv("NETSEC_OPENSSL_CONFIG") or os.getenv("OPENSSL_CONF")
    if configured_path:
        config_path = Path(configured_path)
        if not config_path.is_file():
            raise OpenSSLUnavailableError(
                "NETSEC_OPENSSL_CONFIG or OPENSSL_CONF does not point to an existing openssl.cnf file."
            )
        return config_path

    executable_dir = Path(openssl_path).resolve().parent
    candidates = (
        executable_dir.parent / "ssl" / "openssl.cnf",
        executable_dir.parent / "etc" / "ssl" / "openssl.cnf",
        executable_dir / "openssl.cnf",
        executable_dir / "openssl.cfg",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    raise OpenSSLUnavailableError(
        "OpenSSL configuration was not found. Set NETSEC_OPENSSL_CONFIG to the openssl.cnf path."
    )


def generate_development_certificate() -> tuple[Path, Path]:
    openssl_path = _resolve_openssl_path()
    openssl_config = _resolve_openssl_config(openssl_path)
    certificate_path = settings.tls_cert_file
    key_path = settings.tls_key_file
    if certificate_path.exists() or key_path.exists():
        raise CertificateExistsError(
            "A certificate or private key already exists. Remove both files manually before regenerating."
        )

    certificate_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    arguments = [
        openssl_path,
        "req",
        "-config",
        str(openssl_config),
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        "365",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(certificate_path),
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign,cRLSign",
        "-addext",
        "extendedKeyUsage=serverAuth",
    ]

    try:
        subprocess.run(
            arguments,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError as error:
        raise OpenSSLUnavailableError("The configured OpenSSL executable could not be started.") from error
    except subprocess.TimeoutExpired as error:
        _remove_partial_certificate(certificate_path, key_path)
        raise CertificateGenerationError("OpenSSL timed out while generating the certificate.") from error
    except subprocess.CalledProcessError as error:
        _remove_partial_certificate(certificate_path, key_path)
        details = error.stderr.strip() if error.stderr else "OpenSSL returned a non-zero exit status."
        raise CertificateGenerationError(f"OpenSSL failed to generate the certificate: {details}") from error

    if not certificate_path.is_file() or not key_path.is_file():
        _remove_partial_certificate(certificate_path, key_path)
        raise CertificateGenerationError("OpenSSL did not produce both certificate and private key files.")

    return certificate_path, key_path


def _remove_partial_certificate(certificate_path: Path, key_path: Path) -> None:
    for path in (certificate_path, key_path):
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            raise CertificateGenerationError(
                f"Could not remove incomplete certificate file: {path.name}."
            ) from error
