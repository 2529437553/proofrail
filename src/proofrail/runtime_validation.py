"""Strict runtime validation for the dataclass boundary.

Python type annotations are not runtime guards.  The Gate therefore validates
every nested input record before any enum identity checks or digest helpers are
allowed to run.  Primitive checks are intentionally exact so that, for
example, ``"FAIL"`` cannot impersonate ``EvidenceOutcome.FAIL`` and ``True``
cannot impersonate an integer attempt number.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from enum import Enum
from types import UnionType
from typing import Any, Union, get_args, get_origin, get_type_hints


def conforms_to_type(value: object, annotation: object) -> bool:
    """Return whether *value* exactly conforms to a supported annotation."""

    if annotation is Any:
        return True

    origin = get_origin(annotation)
    arguments = get_args(annotation)
    if origin in {Union, UnionType}:
        return any(conforms_to_type(value, option) for option in arguments)
    if origin is tuple:
        if type(value) is not tuple:
            return False
        if len(arguments) == 2 and arguments[1] is Ellipsis:
            return all(conforms_to_type(item, arguments[0]) for item in value)
        return len(value) == len(arguments) and all(
            conforms_to_type(item, expected)
            for item, expected in zip(value, arguments, strict=True)
        )

    if annotation in {str, int, bool, float, bytes}:
        return type(value) is annotation
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return type(value) is annotation
    if isinstance(annotation, type) and is_dataclass(annotation):
        if type(value) is not annotation:
            return False
        hints = get_type_hints(annotation)
        return all(
            conforms_to_type(getattr(value, field.name), hints[field.name])
            for field in fields(annotation)
        )
    if isinstance(annotation, type):
        return type(value) is annotation
    return False


def conforms_to_dataclass(value: object, expected_type: type[object]) -> bool:
    """Validate an entire nested dataclass graph against resolved annotations."""

    return conforms_to_type(value, expected_type)
