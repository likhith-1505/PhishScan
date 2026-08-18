"""The security report domain: `SecurityReport`, built from a completed `InvestigationResult`.

Deliberately its own aggregate, not a method or property on
`InvestigationResult` — see `services/report/builder.py` for the
`ReportBuilder` that produces one, and `services/report/pdf_renderer.py`
for what turns one into a PDF.
"""
