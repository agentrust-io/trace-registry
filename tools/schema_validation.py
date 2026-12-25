"""A JSON Schema validator whose ``pattern`` must match the whole string.

The registry schemas anchor their patterns with ``^`` and ``$``. JSON Schema
regular expressions are ECMAScript ones, where ``$`` matches only at the end of
the input. In Python's ``re``, ``$`` also matches just before a trailing
newline, so ``jsonschema``'s default search lets ``"abc\\n"`` through
``^[a-z]+$``. ``re.fullmatch`` has to consume the newline as well, so it
refuses the value, as an ECMAScript validator does.

Every pattern in the registry schemas is anchored at both ends, so a full match
accepts what a search accepts, minus the trailing-newline case.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import jsonschema
from jsonschema.exceptions import ValidationError


def _pattern(validator: Any, pattern: str, instance: Any, schema: Any) -> Iterator[ValidationError]:
    if validator.is_type(instance, "string") and re.fullmatch(pattern, instance) is None:
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


FullMatchValidator = jsonschema.validators.extend(
    jsonschema.Draft202012Validator, {"pattern": _pattern}
)
