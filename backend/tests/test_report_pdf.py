from __future__ import annotations

from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph

from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from domain.report.models import ModelStatus
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from services.report.graph_layout import layout_graph
from services.report.pdf_renderer import PdfRenderer, _esc
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME, TEST_PROVENANCE

_PDF_MAGIC = b"%PDF-"
_EOF_MARKER = b"%%EOF"


class TestPdfCreation:
    async def test_render_produces_a_well_formed_pdf(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        assert isinstance(pdf_bytes, bytes)
        assert len(pdf_bytes) > 0
        assert pdf_bytes.startswith(_PDF_MAGIC)
        assert _EOF_MARKER in pdf_bytes[-64:]

    async def test_page_count_is_in_a_sane_range_for_a_multi_finding_report(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        # Counting "/Type /Page" object markers is a cheap, dependency-free
        # proxy for page count without needing a PDF parser as a test dep.
        page_count = pdf_bytes.count(b"/Type /Page")
        # Cover + executive summary/assessment/findings + graph page +
        # technical evidence/sources/context/recommendation — comfortably
        # more than one page, and not hundreds.
        assert 2 <= page_count <= 20

    async def test_report_metadata_is_embedded_in_the_pdf(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        assert b"PhishScan" in pdf_bytes


class TestPdfHandlesMissingAndSparseData:
    async def test_renders_successfully_with_no_findings(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"findings": []}))

        pdf_bytes = PdfRenderer().render(report)
        assert pdf_bytes.startswith(_PDF_MAGIC)

    async def test_renders_successfully_with_no_certificate(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"certificate": None}))

        pdf_bytes = PdfRenderer().render(report)
        assert pdf_bytes.startswith(_PDF_MAGIC)

    async def test_renders_successfully_with_a_single_node_graph(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        sparse_graph = InfrastructureGraph(
            nodes=[InfrastructureNode(provenance=TEST_PROVENANCE, id="n1", type=NodeType.DOMAIN, label=result.domain, is_subject=True)],
            edges=[],
        )
        report = ReportBuilder().build(result.model_copy(update={"infrastructure_graph": sparse_graph}))

        pdf_bytes = PdfRenderer().render(report)
        assert pdf_bytes.startswith(_PDF_MAGIC)

    async def test_renders_successfully_with_a_completely_empty_graph(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        empty_graph = InfrastructureGraph(nodes=[], edges=[])
        report = ReportBuilder().build(result.model_copy(update={"infrastructure_graph": empty_graph}))

        pdf_bytes = PdfRenderer().render(report)
        assert pdf_bytes.startswith(_PDF_MAGIC)

    async def test_renders_successfully_for_a_production_model_status(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"model_status": ModelStatus.PRODUCTION}))
        assert report.assessment.model_status is ModelStatus.PRODUCTION

        pdf_bytes = PdfRenderer().render(report)
        assert pdf_bytes.startswith(_PDF_MAGIC)


class TestGraphLayoutRobustness:
    """`layout_graph` backs the PDF's graph page — a malformed graph must degrade, never crash."""

    def test_empty_graph_returns_empty_positions(self) -> None:
        assert layout_graph(InfrastructureGraph(nodes=[], edges=[])) == {}

    def test_dangling_edge_does_not_raise(self) -> None:
        from domain.infrastructure.enums import EdgeType
        from domain.infrastructure.models import InfrastructureEdge

        graph = InfrastructureGraph(
            nodes=[InfrastructureNode(provenance=TEST_PROVENANCE, id="n1", type=NodeType.DOMAIN, label="example.com", is_subject=True)],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="n1", target="does-not-exist", type=EdgeType.RESOLVES_TO)],
        )
        positions = layout_graph(graph)
        assert set(positions.keys()) == {"n1"}

    def test_every_node_gets_a_position(self) -> None:
        from domain.infrastructure.enums import EdgeType
        from domain.infrastructure.models import InfrastructureEdge

        graph = InfrastructureGraph(
            nodes=[
                InfrastructureNode(provenance=TEST_PROVENANCE, id="dom", type=NodeType.DOMAIN, label="example.com", is_subject=True),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="ip", type=NodeType.IP, label="1.2.3.4"),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="orphan", type=NodeType.ASN, label="AS1"),  # unreachable from subject
            ],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="dom", target="ip", type=EdgeType.RESOLVES_TO)],
        )
        positions = layout_graph(graph)
        assert set(positions.keys()) == {"dom", "ip", "orphan"}
        assert positions["dom"][0] == 0  # subject anchors column 0


class TestPdfTreatsUntrustedTextAsText:
    """Regression: reportlab `Paragraph` parses a mini-markup language.

    Untrusted strings reached it unescaped, which meant a target URL could
    (a) crash PDF rendering outright and (b) silently change what the report
    said it investigated. Both are reproduced below against the real
    renderer. See `_esc` in `services/report/pdf_renderer.py`.
    """

    async def test_unbalanced_markup_in_a_url_does_not_break_rendering(
        self, investigation_service: InvestigationService
    ) -> None:
        """A bare "<" used to raise inside `doc.build()`, so `GET
        /reports/{id}/download` returned HTTP 500 for an investigation whose
        report had generated perfectly well — a permanently un-downloadable
        report."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}/<unclosed")
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        assert pdf_bytes.startswith(_PDF_MAGIC)

    async def test_stray_closing_tag_in_a_url_does_not_break_rendering(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}/a<b>c")
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        assert pdf_bytes.startswith(_PDF_MAGIC)

    @staticmethod
    def _drawn_text(raw: str) -> str:
        """What reportlab will actually *draw* for `raw` once escaped.

        PDF content streams are compressed, so asserting on the rendered
        bytes proves nothing. `Paragraph.frags` is the parsed result right
        before drawing — joining it back recovers the exact characters that
        reach the page, which is the property under test.
        """
        style = getSampleStyleSheet()["Normal"]
        return "".join(frag.text for frag in Paragraph(_esc(raw), style).frags)

    async def test_balanced_markup_is_not_interpreted_as_formatting(
        self, investigation_service: InvestigationService
    ) -> None:
        """The one that actually falsified evidence: "pay<b>pal</b>-login"
        rendered as "paypal-login", so the PDF showed a *different* URL than
        the one investigated."""
        url = f"https://{LEGITIMATE_HOSTNAME}/pay<b>pal</b>-login"
        result = await investigation_service.investigate(url)
        report = ReportBuilder().build(result)

        pdf_bytes = PdfRenderer().render(report)

        assert pdf_bytes.startswith(_PDF_MAGIC)
        # Every character survives to the page — no tag is swallowed.
        assert self._drawn_text(url) == url
        assert self._drawn_text("pay<b>pal</b>-login") == "pay<b>pal</b>-login"

    async def test_image_markup_never_becomes_a_file_read(
        self, investigation_service: InvestigationService
    ) -> None:
        """`<img src="..."/>` makes reportlab open that path/URL — a local
        file read and SSRF primitive. URL input can't carry the attribute
        syntax today (the whitespace rule blocks it), but the same table
        renders registrar names, ASN organizations, and certificate issuer
        strings, none of which are whitespace-constrained. Injected here at
        the field a provider would actually populate."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        hostile = '<img src="/etc/passwd" width="9" height="9"/>'
        poisoned = result.model_copy(
            update={"infrastructure": result.infrastructure.model_copy(update={"registrar": hostile})}
        )
        report = ReportBuilder().build(poisoned)

        # Unescaped, this raised UnidentifiedImageError from inside
        # doc.build() after opening /etc/passwd.
        pdf_bytes = PdfRenderer().render(report)

        assert pdf_bytes.startswith(_PDF_MAGIC)
        assert self._drawn_text(hostile) == hostile
