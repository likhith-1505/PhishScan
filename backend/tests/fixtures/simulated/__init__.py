"""Deterministic simulated providers and fixtures — TEST AND DEMO ONLY.

This package used to live at `backend/src/mocks/` and `backend/src/providers/*/mock.py`,
which meant fabricated infrastructure data shipped inside the production
image and was selectable at runtime by an environment variable that defaulted
to it. It is now outside `src/` entirely: the shipped application cannot
import it, `.dockerignore` keeps `tests/` out of the image, and
`tests/test_no_fixture_leakage.py` fails on any production module that
reaches for it.

Everything here fabricates its answers. Every provider reports a `mock_*`
identity, which `providers/source.py` registers as simulated, so any node or
edge built on it is marked `simulated` and can never read as observed.
"""
