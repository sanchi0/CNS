from pydantic import BaseModel, Field


class TLSStatusResponse(BaseModel):
    running: bool
    host: str
    port: int
    certificate_configured: bool


class TLSCertificateResponse(BaseModel):
    configured: bool
    message: str


class TLSExchangeRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class CertificateMetadata(BaseModel):
    subject: str
    issuer: str
    subject_alt_names: list[str]
    not_before: str
    not_after: str
    serial_number: str
    sha256_fingerprint: str


class TLSHandshakeInfo(BaseModel):
    tls_version: str
    cipher_name: str
    cipher_protocol: str
    cipher_bits: int
    certificate: CertificateMetadata


class TLSExchangeResponse(BaseModel):
    endpoint: str
    echoed_message: str
    received_bytes: int
    handshake: TLSHandshakeInfo
