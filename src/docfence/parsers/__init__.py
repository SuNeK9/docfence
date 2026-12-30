"""Format parser plugin package."""

from docfence.parsers.base import DocumentParser
from docfence.parsers.docx_parser import DocxParser
from docfence.parsers.html_parser import HtmlParser
from docfence.parsers.markdown_parser import MarkdownParser
from docfence.parsers.pdf_parser import PdfParser
from docfence.parsers.text_parser import TextParser

__all__ = [
    "DocumentParser",
    "DocxParser",
    "HtmlParser",
    "MarkdownParser",
    "PdfParser",
    "TextParser",
]
