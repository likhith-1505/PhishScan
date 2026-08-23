"""Renders a `SecurityReport` to PDF bytes.

Built directly on reportlab's Platypus flowables plus one custom `Flowable`
for the infrastructure graph — not an HTML-to-PDF pipeline, and not a
screenshot of the web UI. See `backend/README.md`'s "Report generation"
section for why reportlab was chosen over WeasyPrint/browser automation.

Security posture (see the report-engine milestone's constraints): this
module never fetches a URL, never renders arbitrary HTML/CSS, never
executes JavaScript, and never touches the filesystem — `render()` takes a
`SecurityReport` (already-structured data) and returns `bytes` entirely
in memory.
"""

from __future__ import annotations

import io
from collections import Counter
from collections.abc import Callable
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from domain.findings.enums import Severity
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from domain.investigation.enums import GraphContextStrength, RiskCategory
from domain.report.models import (
    Assessment,
    ModelStatus,
    ReportFinding,
    SecurityReport,
    TechnicalEvidenceRow,
)
from services.report.graph_layout import layout_graph

_PAGE_SIZE = LETTER
_MARGIN = 0.75 * inch

_INK = HexColor("#111318")
_MUTED = HexColor("#5b6270")
_BORDER = HexColor("#d8dbe2")
_ACCENT = HexColor("#4f39e0")  # the same restrained violet/indigo as the product's system accent
_PAPER_MUTED = HexColor("#f4f4f6")

def _risk_score_text(assessment: Assessment) -> str:
    """The score as printed, or an explicit refusal to print one.

    `Assessment.risk_score` is always populated — the detectors do produce a
    number — but on an unassessed investigation there is no evidence for it to
    be a score *of*. Printing it put "RISK SCORE 13 / 100" two lines above a
    narrative saying no risk score is reported, and a reader scanning the
    metric strip would have taken the number.
    """
    if assessment.verdict is RiskCategory.UNASSESSED:
        return "Not reported"
    return f"{assessment.risk_score:.0f} / 100"


_RISK_COLOR: dict[RiskCategory, HexColor] = {
    # Neutral grey, deliberately not the low-risk green: an unassessed target
    # must not be coloured as a safe one on a printed page that outlives the
    # context it was produced in.
    RiskCategory.UNASSESSED: HexColor("#57534e"),
    RiskCategory.LOW: HexColor("#0f8a5f"),
    RiskCategory.GUARDED: HexColor("#0369a1"),
    RiskCategory.SUSPICIOUS: HexColor("#b45309"),
    RiskCategory.HIGH_RISK: HexColor("#c2410c"),
    RiskCategory.CRITICAL: HexColor("#b91c1c"),
}
_RISK_LABEL: dict[RiskCategory, str] = {
    RiskCategory.UNASSESSED: "NOT ASSESSED",
    RiskCategory.LOW: "LOW",
    RiskCategory.GUARDED: "GUARDED",
    RiskCategory.SUSPICIOUS: "SUSPICIOUS",
    RiskCategory.HIGH_RISK: "HIGH RISK",
    RiskCategory.CRITICAL: "CRITICAL",
}
_SEVERITY_COLOR: dict[Severity, HexColor] = {
    Severity.LOW: HexColor("#0f8a5f"),
    Severity.MEDIUM: HexColor("#b45309"),
    Severity.HIGH: HexColor("#c2410c"),
    Severity.CRITICAL: HexColor("#b91c1c"),
}
_NOT_AVAILABLE = "Not available"


def _esc(value: str) -> str:
    """Escape a string that is *content*, before it reaches a `Paragraph`.

    reportlab's `Paragraph` does not take plain text — it parses a small
    XML-ish markup language (`<b>`, `<br/>`, `<font>`, `<img src=.../>`,
    ...). Every untrusted string that reaches one therefore has to be
    escaped, exactly like interpolating into HTML:

    - Unbalanced markup raised inside `doc.build()`, so a target URL
      containing a bare "<" made the report permanently un-downloadable
      (HTTP 500) even though the report itself generated fine.
    - Balanced markup was silently *interpreted*: a URL path of
      "pay<b>pal</b>-login" rendered in the PDF as "paypal-login" — a
      security report showing a different URL than the one investigated.
    - `<img src="..."/>` makes reportlab open that path or URL. Untrusted
      text reaching a Paragraph unescaped is a local-file-read/SSRF
      primitive; URL input can't currently carry it (the whitespace rule in
      `services/investigation/url_normalization.py` blocks the attribute
      syntax), but third-party provider strings — registrar names, ASN
      organizations, certificate issuer/subject — are not whitespace-
      constrained and land in the same tables.

    Only ever applied to values; the renderer's own deliberate markup
    (`<b>`, `<br/>` separators) is composed *around* already-escaped parts.
    """
    return _xml_escape(value)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "cover_kicker", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=11,
            textColor=_ACCENT, spaceAfter=4, tracking=2,
        ),
        "cover_title": ParagraphStyle(
            "cover_title", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=26,
            textColor=_INK, leading=30, spaceAfter=28,
        ),
        "cover_label": ParagraphStyle(
            "cover_label", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=9,
            textColor=_MUTED, spaceAfter=2,
        ),
        "cover_value_mono": ParagraphStyle(
            "cover_value_mono", parent=base["Normal"], fontName="Courier", fontSize=13,
            textColor=_INK, spaceAfter=16,
        ),
        "cover_verdict": ParagraphStyle(
            "cover_verdict", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=22, spaceAfter=6,
        ),
        "cover_score": ParagraphStyle(
            "cover_score", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=15,
            textColor=_INK, spaceAfter=24,
        ),
        "cover_footer": ParagraphStyle(
            "cover_footer", parent=base["Normal"], fontName="Helvetica", fontSize=9, textColor=_MUTED,
        ),
        "h1": ParagraphStyle(
            "h1", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=15, textColor=_INK,
            spaceBefore=18, spaceAfter=10, borderPadding=0,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=11, textColor=_INK,
            spaceBefore=12, spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "body", parent=base["Normal"], fontName="Helvetica", fontSize=9.5, textColor=_INK, leading=14,
        ),
        "caption": ParagraphStyle(
            "caption", parent=base["Normal"], fontName="Helvetica", fontSize=8, textColor=_MUTED, leading=11,
        ),
        "label": ParagraphStyle(
            "label", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=7.5, textColor=_MUTED,
        ),
        "mono": ParagraphStyle(
            "mono", parent=base["Normal"], fontName="Courier", fontSize=9, textColor=_INK, leading=13,
        ),
        "mono_muted": ParagraphStyle(
            "mono_muted", parent=base["Normal"], fontName="Courier-Oblique", fontSize=9, textColor=_MUTED,
        ),
        "finding_title": ParagraphStyle(
            "finding_title", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=11, textColor=_INK,
            spaceBefore=2, spaceAfter=4,
        ),
    }


class GraphPageFlowable(Flowable):  # type: ignore[misc]  # reportlab ships no type stubs
    """Draws the infrastructure graph as vector shapes sized for a full report page.

    Deliberately not a screenshot of the web canvas: node positions come
    from `services.report.graph_layout.layout_graph` (the same
    `graph.nodes`/`graph.edges` the frontend renders, laid out fresh for a
    static page), and everything — boxes, lines, arrowheads, text — is
    drawn directly, so it stays crisp at any zoom level in a PDF viewer.
    """

    def __init__(self, graph: InfrastructureGraph, width: float, height: float):
        super().__init__()
        self.graph = graph
        self.width = width
        self.height = height

    def wrap(self, available_width: float, available_height: float) -> tuple[float, float]:
        return self.width, self.height

    def draw(self) -> None:
        canvas: Canvas = self.canv
        canvas.setStrokeColor(_BORDER)
        canvas.rect(0, 0, self.width, self.height, stroke=1, fill=0)

        if not self.graph.nodes:
            canvas.setFont("Helvetica", 10)
            canvas.setFillColor(_MUTED)
            canvas.drawCentredString(self.width / 2, self.height / 2, "No infrastructure graph data available.")
            return

        positions = layout_graph(self.graph)
        columns = max((c for c, _ in positions.values()), default=0) + 1
        rows_per_column = Counter(c for c, _ in positions.values())
        max_rows = max(rows_per_column.values(), default=1)

        legend_h = 22
        top_pad, side_pad, bottom_pad = 14, 16, legend_h + 10
        box_w, box_h = 118, 32
        plot_w = self.width - 2 * side_pad
        plot_h = self.height - top_pad - bottom_pad

        col_gap = (plot_w - box_w) / max(columns - 1, 1) if columns > 1 else 0
        row_gap = plot_h / max_rows

        def center_of(node_id: str) -> tuple[float, float]:
            col, row = positions[node_id]
            rows_here = rows_per_column[col]
            # Center this column's nodes vertically within the plot area.
            column_height = rows_here * row_gap
            y_offset = (plot_h - column_height) / 2
            x = side_pad + col * col_gap + box_w / 2
            y = self.height - top_pad - y_offset - row * row_gap - row_gap / 2
            return x, y

        # Edges first, so node boxes sit visually on top of the lines.
        canvas.setLineWidth(0.8)
        for edge in self.graph.edges:
            if edge.source not in positions or edge.target not in positions:
                continue
            x1, y1 = center_of(edge.source)
            x2, y2 = center_of(edge.target)
            canvas.setStrokeColor(HexColor("#9a9fb0"))
            canvas.line(x1 + box_w / 2, y1, x2 - box_w / 2, y2)
            # A small arrowhead at the target end.
            self._arrowhead(canvas, x2 - box_w / 2, y2)
            canvas.setFont("Helvetica", 6)
            canvas.setFillColor(_MUTED)
            mid_x, mid_y = (x1 + box_w / 2 + x2 - box_w / 2) / 2, (y1 + y2) / 2 + 3
            canvas.drawCentredString(mid_x, mid_y, edge.type.value.replace("_", " "))

        seen_types: set[str] = set()
        for node in self.graph.nodes:
            if node.id not in positions:
                continue
            x, y = center_of(node.id)
            seen_types.add(node.type.value)
            self._draw_node(canvas, node, x, y, box_w, box_h)

        self._draw_legend(canvas, sorted(seen_types), legend_h)

    @staticmethod
    def _arrowhead(canvas: Canvas, x: float, y: float) -> None:
        size = 3.5
        canvas.setFillColor(HexColor("#9a9fb0"))
        path = canvas.beginPath()
        path.moveTo(x, y)
        path.lineTo(x - size, y - size / 1.6)
        path.lineTo(x - size, y + size / 1.6)
        path.close()
        canvas.drawPath(path, fill=1, stroke=0)

    def _draw_node(
        self, canvas: Canvas, node: InfrastructureNode, x: float, y: float, box_w: float, box_h: float
    ) -> None:
        left, bottom = x - box_w / 2, y - box_h / 2
        is_subject = node.is_subject
        severity = _SEVERITY_COLOR_FOR_NODE.get(node.severity.value) if node.severity else None

        canvas.setFillColor(colors.white)
        canvas.setStrokeColor(_ACCENT if is_subject else _BORDER)
        canvas.setLineWidth(1.6 if is_subject else 0.8)
        canvas.roundRect(left, bottom, box_w, box_h, 3, fill=1, stroke=1)

        if is_subject:
            canvas.setFont("Helvetica-Bold", 5.5)
            canvas.setFillColor(_ACCENT)
            canvas.drawString(left + 5, bottom + box_h - 9, "TARGET")

        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(_INK)
        label = node.label if len(node.label) <= 24 else node.label[:22] + "…"
        canvas.drawString(left + 5, bottom + box_h / 2 - 1, label)

        canvas.setFont("Helvetica", 6)
        canvas.setFillColor(_MUTED)
        meta = node.metadata.get("description") or node.type.value.replace("_", " ")
        canvas.drawString(left + 5, bottom + 5, meta[:28])

        if severity:
            canvas.setFillColor(severity)
            canvas.circle(left + box_w - 7, bottom + box_h - 7, 2.2, fill=1, stroke=0)

    @staticmethod
    def _draw_legend(canvas: Canvas, node_types: list[str], legend_h: float) -> None:
        canvas.setFont("Helvetica", 6.5)
        canvas.setFillColor(_MUTED)
        x = 16.0
        y = 10.0
        canvas.drawString(x, y, "NODE TYPES:")
        x += 55
        for node_type in node_types:
            label = node_type.replace("_", " ").title()
            canvas.circle(x, y + 2, 2, fill=1, stroke=0)
            canvas.drawString(x + 6, y, label)
            x += 14 + 5.5 * len(label)


_SEVERITY_COLOR_FOR_NODE = {
    "critical": HexColor("#b91c1c"),
    "high_risk": HexColor("#c2410c"),
    "suspicious": HexColor("#b45309"),
}


def _finding_block(finding: ReportFinding, styles: dict[str, ParagraphStyle]) -> KeepTogether:
    color = _SEVERITY_COLOR[finding.severity]
    header = Table(
        [[Paragraph(f"<b>{_esc(finding.id)}</b>", styles["mono"]), Paragraph(f"<b>{_esc(finding.severity.value.upper())}</b>",
            ParagraphStyle("sev", parent=styles["label"], textColor=color, fontSize=8.5))]],
        colWidths=[70, 400],
    )
    header.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))

    evidence_lines = "<br/>".join(f"— {e.label}: {e.value}" for e in finding.evidence) or "No evidence items recorded."

    body = [
        header,
        Paragraph(_esc(finding.title), styles["finding_title"]),
        Paragraph(_esc(finding.description), styles["body"]),
        Spacer(1, 4),
        Paragraph(f"<b>Evidence</b> ({finding.evidence_count} observation(s))", styles["label"]),
        Paragraph(evidence_lines, styles["mono_muted"]),
        Spacer(1, 4),
        Paragraph("<b>Why it matters</b>", styles["label"]),
        Paragraph(_esc(finding.why_it_matters), styles["body"]),
        Spacer(1, 4),
        Paragraph("<b>Recommendation</b>", styles["label"]),
        Paragraph(_esc(finding.recommendation), styles["body"]),
        Spacer(1, 14),
    ]
    return KeepTogether(body)


def _kv_table(rows: list[TechnicalEvidenceRow], styles: dict[str, ParagraphStyle]) -> Table:
    data = [
        [
            Paragraph(_esc(row.label), styles["label"]),
            Paragraph(_esc(row.value) if row.value else _NOT_AVAILABLE, styles["mono"] if row.value else styles["mono_muted"]),
        ]
        for row in rows
    ]
    table = Table(data, colWidths=[150, 320])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _BORDER),
            ]
        )
    )
    return table


def _page_decoration(report: SecurityReport) -> Callable[[Canvas, object], None]:
    def _draw(canvas: Canvas, doc: object) -> None:
        page_number = canvas.getPageNumber()
        if page_number == 1:
            return  # the cover page carries no header/footer chrome
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(_MUTED)
        canvas.drawString(_MARGIN, _PAGE_SIZE[1] - 0.5 * inch, "PHISHSCAN")
        canvas.drawRightString(_PAGE_SIZE[0] - _MARGIN, _PAGE_SIZE[1] - 0.5 * inch, report.metadata.domain)
        canvas.setStrokeColor(_BORDER)
        canvas.line(_MARGIN, _PAGE_SIZE[1] - 0.55 * inch, _PAGE_SIZE[0] - _MARGIN, _PAGE_SIZE[1] - 0.55 * inch)

        canvas.setFont("Helvetica", 7)
        canvas.drawString(_MARGIN, 0.5 * inch, report.metadata.report_version)
        canvas.drawRightString(_PAGE_SIZE[0] - _MARGIN, 0.5 * inch, f"Page {page_number}")
        canvas.restoreState()

    return _draw


class PdfRenderer:
    """Renders a `SecurityReport` to PDF bytes — the only place in the report
    engine that touches reportlab's drawing API."""

    def render(self, report: SecurityReport) -> bytes:
        buffer = io.BytesIO()
        styles = _styles()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=_PAGE_SIZE,
            topMargin=_MARGIN,
            bottomMargin=_MARGIN,
            leftMargin=_MARGIN,
            rightMargin=_MARGIN,
            title=f"PhishScan Security Report — {report.metadata.domain}",
            author="PhishScan by Lukstack",
        )

        story: list[object] = []
        story += self._cover(report, styles)
        story.append(PageBreak())
        story += self._executive_summary(report, styles)
        story += self._assessment(report, styles)
        story += self._findings(report, styles)
        story += self._infrastructure(report, styles)
        story += self._technical_evidence(report, styles)
        story += self._evidence_sources(report, styles)
        story += self._graph_context(report, styles)
        story += self._recommendation(report, styles)
        story += self._disclaimers(report, styles)

        decorate = _page_decoration(report)
        doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
        return buffer.getvalue()

    # -- sections ---------------------------------------------------------

    def _cover(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        meta = report.metadata
        verdict_color = _RISK_COLOR[meta.verdict]
        elements: list[object] = [
            Spacer(1, 1.2 * inch),
            Paragraph("PHISHSCAN", ParagraphStyle("brand", parent=styles["cover_title"], fontSize=30)),
            Paragraph("SECURITY INVESTIGATION REPORT", styles["cover_kicker"]),
            Spacer(1, 0.6 * inch),
            Paragraph("TARGET", styles["cover_label"]),
            Paragraph(_esc(meta.domain), styles["cover_value_mono"]),
            Paragraph(
                _RISK_LABEL[meta.verdict],
                ParagraphStyle("verdict", parent=styles["cover_verdict"], textColor=verdict_color),
            ),
        ]
        if meta.risk_score is not None:
            elements.append(Paragraph(f"{meta.risk_score:.0f} / 100", styles["cover_score"]))
        elements += [
            Spacer(1, 0.4 * inch),
            Paragraph("INVESTIGATION", styles["cover_label"]),
            Paragraph(_esc(meta.investigation_id), styles["cover_value_mono"]),
            Paragraph("ANALYSIS TIMESTAMP", styles["cover_label"]),
            Paragraph(meta.generated_at.strftime("%d %B %Y, %H:%M UTC"), styles["cover_value_mono"]),
            Spacer(1, 1.4 * inch),
            Paragraph("LUKSTACK", ParagraphStyle("lukstack", parent=styles["cover_footer"], fontName="Helvetica-Bold")),
            Paragraph(_esc(meta.report_version), styles["cover_footer"]),
        ]
        return elements

    def _executive_summary(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        summary = report.executive_summary
        metrics = Table(
            [
                [
                    self._metric_cell("ASSESSMENT", _RISK_LABEL[report.assessment.verdict], styles,
                                       _RISK_COLOR[report.assessment.verdict]),
                    self._metric_cell("RISK SCORE", _risk_score_text(report.assessment), styles),
                    self._metric_cell("FINDINGS", str(summary.findings_count), styles),
                    self._metric_cell("RELATED DOMAINS", str(summary.related_domains_count), styles),
                    self._metric_cell("COVERAGE", f"{summary.evidence_coverage:.0f}%", styles),
                ]
            ],
            colWidths=[100] * 5,
        )
        metrics.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return [
            Paragraph("EXECUTIVE SUMMARY", styles["h1"]),
            metrics,
            Spacer(1, 12),
            Paragraph(_esc(summary.narrative), styles["body"]),
        ]

    @staticmethod
    def _metric_cell(label: str, value: str, styles: dict[str, ParagraphStyle], color: HexColor | None = None) -> Table:
        value_style = ParagraphStyle("metric_value", parent=styles["h2"], textColor=color or _INK, spaceBefore=2)
        inner = Table([[Paragraph(label, styles["label"])], [Paragraph(value, value_style)]])
        inner.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0)]))
        return inner

    def _assessment(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        a = report.assessment
        model_status_label = (
            "Experimental — development-build model" if a.model_status is ModelStatus.EXPERIMENTAL
            else "Production"
        )
        rows = [
            TechnicalEvidenceRow(label="Threat level", value=_RISK_LABEL[a.verdict]),
            TechnicalEvidenceRow(label="Risk score", value=_risk_score_text(a)),
            TechnicalEvidenceRow(
                label="Model confidence",
                # "Not reported", never a number: no detector in this build
                # produces a calibrated confidence, and a printed percentage
                # would be read as one.
                value="Not reported" if a.model_confidence is None else f"{a.model_confidence:.0f}%",
            ),
            TechnicalEvidenceRow(label="Evidence coverage", value=f"{a.evidence_coverage:.0f}%"),
            TechnicalEvidenceRow(label="Model status", value=model_status_label),
        ]
        return [Paragraph("ASSESSMENT", styles["h1"]), _kv_table(rows, styles)]

    def _findings(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        elements: list[object] = [Paragraph("KEY FINDINGS", styles["h1"])]
        if not report.findings:
            elements.append(Paragraph("No findings were identified for this investigation.", styles["body"]))
            return elements
        for finding in report.findings:
            elements.append(_finding_block(finding, styles))
        return elements

    def _infrastructure(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        infra = report.infrastructure
        ctx = infra.graph_context
        summary_rows = [
            TechnicalEvidenceRow(label="Nodes", value=str(ctx.node_count)),
            TechnicalEvidenceRow(label="Relationships", value=str(ctx.edge_count)),
            TechnicalEvidenceRow(label="Related domains", value=str(ctx.related_domain_count)),
        ]
        observations = "<br/>".join(f"— {_esc(o)}" for o in infra.observations)
        elements: list[object] = [
            Paragraph("INFRASTRUCTURE ANALYSIS", styles["h1"]),
            _kv_table(summary_rows, styles),
            Spacer(1, 8),
            Paragraph(observations, styles["body"]),
            PageBreak(),
            Paragraph("INFRASTRUCTURE RELATIONSHIP MAP", styles["h1"]),
            Paragraph(
                "Rendered directly from the investigation's own graph data — the same "
                "nodes and relationships shown in the product's interactive graph.",
                styles["caption"],
            ),
            Spacer(1, 8),
            GraphPageFlowable(infra.graph, width=_PAGE_SIZE[0] - 2 * _MARGIN, height=5.5 * inch),
        ]
        return elements

    def _technical_evidence(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        elements: list[object] = [Paragraph("TECHNICAL EVIDENCE", styles["h1"])]
        for section in report.technical_evidence:
            elements.append(Paragraph(_esc(section.heading.upper()), styles["h2"]))
            elements.append(_kv_table(section.rows, styles))
            elements.append(Spacer(1, 6))
        return elements

    def _evidence_sources(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        elements: list[object] = [Paragraph("EVIDENCE SOURCES", styles["h1"])]
        if not report.evidence_sources:
            elements.append(Paragraph("No external evidence sources contributed to this investigation.", styles["body"]))
            return elements
        rows = [
            TechnicalEvidenceRow(label=entry.source, value=entry.contribution) for entry in report.evidence_sources
        ]
        elements.append(_kv_table(rows, styles))
        return elements

    def _graph_context(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        ctx = report.infrastructure.graph_context
        rows = [
            TechnicalEvidenceRow(label="Graph context", value=ctx.strength.value.title()),
            TechnicalEvidenceRow(label="Nodes", value=str(ctx.node_count)),
            TechnicalEvidenceRow(label="Edges", value=str(ctx.edge_count)),
            TechnicalEvidenceRow(label="Target degree", value=str(ctx.target_degree)),
            TechnicalEvidenceRow(label="Neighbour count", value=str(ctx.neighbor_count)),
            TechnicalEvidenceRow(label="Related domains", value=str(ctx.related_domain_count)),
        ]
        note = (
            "Graph context describes the amount of infrastructure evidence available to the "
            "investigation. It is not a confidence score. Limited graph context does not imply "
            "the target is safe."
            if ctx.strength is GraphContextStrength.LIMITED
            else "Graph context describes the amount of infrastructure evidence available to the "
            "investigation — it is not a confidence score."
        )
        return [Paragraph("GRAPH CONTEXT", styles["h1"]), _kv_table(rows, styles), Spacer(1, 6),
                Paragraph(note, styles["caption"])]

    def _recommendation(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        box = Table(
            [[Paragraph(_esc(report.recommendation), styles["body"])]],
            colWidths=[_PAGE_SIZE[0] - 2 * _MARGIN],
        )
        box.setStyle(
            TableStyle(
                [
                    ("BOX", (0, 0), (-1, -1), 0.8, _ACCENT),
                    ("BACKGROUND", (0, 0), (-1, -1), _PAPER_MUTED),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        return [Paragraph("RECOMMENDATION", styles["h1"]), box]

    def _disclaimers(self, report: SecurityReport, styles: dict[str, ParagraphStyle]) -> list[object]:
        elements: list[object] = [Paragraph("LIMITATIONS", styles["h2"])]
        for disclaimer in report.disclaimers:
            elements.append(Paragraph(_esc(disclaimer), styles["caption"]))
            elements.append(Spacer(1, 4))
        return elements
