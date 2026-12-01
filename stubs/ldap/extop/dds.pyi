from _typeshed import Incomplete
from ldap.extop import ExtendedRequest, ExtendedResponse
from pyasn1.type import univ

class RefreshRequest(ExtendedRequest):
    requestName: str
    defaultRequestTtl: int
    class RefreshRequestValue(univ.Sequence):
        componentType: Incomplete

    entryName: Incomplete
    requestTtl: Incomplete

    def __init__(self, requestName: str | None = None, entryName: str | bytes | None = None, requestTtl: int | None = None) -> None: ...
    def encodedRequestValue(self) -> bytes: ...

class RefreshResponse(ExtendedResponse):
    responseName: str | None
    class RefreshResponseValue(univ.Sequence):
        componentType: Incomplete

    responseTtl: Incomplete

    def decodeResponseValue(self, value: bytes | None) -> int: ...
