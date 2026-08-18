"""The report engine: `InvestigationResult` -> `SecurityReport` -> PDF bytes.

`ReportBuilder` (builder.py) does the first step, `PdfRenderer`
(pdf_renderer.py) the second. Neither performs network requests, runs ML
inference, or queries a provider — both are pure functions over already-
computed data, which is what makes them independently unit-testable and
keeps report generation fast and deterministic.
"""
