"""Startup Factory project-scoped installer."""

from __future__ import annotations


__all__ = ["__version__"]


def __getattr__(name: str) -> str:
    # Resolved on first use: looking up installed package metadata costs about
    # 10 ms, and most helper processes that import this package never ask.
    if name != "__version__":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib.metadata import PackageNotFoundError, version

    try:
        resolved = version("startup-factory")
    except PackageNotFoundError:  # Source checkout and focused unit tests.
        resolved = "0+unknown"
    globals()["__version__"] = resolved
    return resolved
