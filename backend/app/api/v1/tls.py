from fastapi import APIRouter, HTTPException

from app.schemas.tls import (
    TLSCertificateResponse,
    TLSExchangeRequest,
    TLSExchangeResponse,
    TLSStatusResponse,
)
from app.tls.certificates import (
    CertificateExistsError,
    CertificateGenerationError,
    OpenSSLUnavailableError,
    generate_development_certificate,
)
from app.tls.server import (
    TLSConfigurationError,
    TLSServiceError,
    tls_demo_server,
)

router = APIRouter(prefix="/tls", tags=["HTTPS demo"])


@router.get("/status", response_model=TLSStatusResponse)
def get_tls_status() -> TLSStatusResponse:
    return TLSStatusResponse(**tls_demo_server.status())


@router.post("/certificate/generate", response_model=TLSCertificateResponse)
def generate_certificate() -> TLSCertificateResponse:
    try:
        generate_development_certificate()
    except CertificateExistsError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except OpenSSLUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CertificateGenerationError as error:
        raise HTTPException(status_code=500, detail=str(error)) from error

    return TLSCertificateResponse(
        configured=True,
        message="Self-signed localhost development certificate generated with OpenSSL.",
    )


@router.post("/start", response_model=TLSStatusResponse)
def start_tls_server() -> TLSStatusResponse:
    try:
        state = tls_demo_server.start()
    except TLSConfigurationError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except OSError as error:
        raise HTTPException(
            status_code=409,
            detail=f"Could not start the localhost HTTPS server: {error}",
        ) from error
    return TLSStatusResponse(**state)


@router.post("/stop", response_model=TLSStatusResponse)
def stop_tls_server() -> TLSStatusResponse:
    try:
        state = tls_demo_server.stop()
    except TLSServiceError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    return TLSStatusResponse(**state)


@router.post("/exchange", response_model=TLSExchangeResponse)
def exchange_over_tls(payload: TLSExchangeRequest) -> TLSExchangeResponse:
    try:
        response = tls_demo_server.exchange(payload.message)
    except TLSServiceError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    return TLSExchangeResponse(**response)
