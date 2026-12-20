"""Pytest bootstrap isolating upstream Pyramid/WebOb/pkg_resources import deprecations."""

from __future__ import annotations

import importlib
import warnings

# Pyramid 2.x depends on WebOb (which imports stdlib 'cgi' on Python 3.12) and
# setuptools' pkg_resources (which emits UserWarning on setuptools>=75).
# Pre-importing those upstream modules inside a scoped catch_warnings() keeps
# `pytest -W error` 100% strict for all pyramid_paymos code and tests.
with warnings.catch_warnings():
    warnings.filterwarnings(
        "ignore",
        message=r".*'cgi' is deprecated.*",
        category=DeprecationWarning,
    )
    warnings.filterwarnings(
        "ignore",
        message=r".*pkg_resources is deprecated.*",
        category=UserWarning,
    )
    warnings.filterwarnings(
        "ignore",
        message=r".*pkg_resources is deprecated.*",
        category=DeprecationWarning,
    )
    warnings.filterwarnings(
        "ignore",
        message=r".*declare_namespace.*",
        category=DeprecationWarning,
    )
    importlib.import_module("webob")
    importlib.import_module("pyramid.config")
    importlib.import_module("pyramid.response")
