from collections.abc import Sequence
from typing import Any, ClassVar

from _typeshed import Incomplete

class Constant:
    c_template: ClassVar[str | None]
    name: Incomplete
    requirements: Incomplete
    doc: Incomplete

    def __init__(self, name: str, optional: bool = False, requirements: Sequence[str] = (), doc: str | None = None) -> None: ...

class Error(Constant):
    c_template: ClassVar[str | None]

class Int(Constant):
    c_template: ClassVar[str | None]

class TLSInt(Int):
    def __init__(self, *args: Any, **kwargs: Any) -> None: ...

class Feature(Constant):
    c_template: ClassVar[str | None]
    c_feature: Incomplete

    def __init__(self, name: str, c_feature: str, **kwargs: Any) -> None: ...

class Str(Constant):
    c_template: ClassVar[str | None]

API_2004: str
CONSTANTS: Incomplete

def print_header() -> None: ...
def render_pyi() -> str: ...
def generate_pyi() -> None: ...
def check_pyi() -> int: ...
