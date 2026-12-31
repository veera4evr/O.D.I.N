from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

import openpyxl
from pydantic import BaseModel, ConfigDict, Field
from pypdf import PdfReader

from app.retrieval.firewall import screen_document_content

SupportedFileType = Literal["pdf", "csv", "xlsx", "txt", "md"]

ALLOWED_EXTENSIONS: dict[str, SupportedFileType] = {
    ".pdf": "pdf",
    ".csv": "csv",
    ".xlsx": "xlsx",
    ".txt": "txt",
    ".md": "md",
}

_MACRO_OR_EXECUTABLE_SUFFIXES = frozenset(
    {".xlsm", ".xlsb", ".docm", ".pptm", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".msi"}
)

DEFAULT_CHUNK_CHAR_LIMIT = 900
DEFAULT_CHUNK_OVERLAP = 120
MAX_SCHEMA_CONTENT_CHARS = 3_900
SAFE_MCP_ENVELOPE_MAX_BYTES = 52_000
MAX_CHUNKS_PER_MCP_BATCH = 5
MAX_PDF_PAGES = 200
MAX_ZIP_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_ZIP_ENTRIES = 1_000
MAX_ZIP_RATIO = 100.0

_DOC_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,47}$")
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_-]+")


class DocumentParseError(RuntimeError):
    """Fail-closed validation/parsing error for uploaded documents."""

    def __init__(self, *, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message


class ParsedChunk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk_index: int = Field(ge=0, le=1000)
    doc_code: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1, max_length=4000)
    injection_flagged: bool
    injection_indicators: list[str] = Field(default_factory=list)


class ParsedDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_filename: str = Field(min_length=1, max_length=128)
    file_type: SupportedFileType
    doc_code_prefix: str = Field(min_length=1, max_length=48)
    title: str = Field(min_length=1, max_length=200)
    total_chars: int = Field(ge=1)
    chunks: list[ParsedChunk] = Field(min_length=1, max_length=250)
    injection_flagged: bool
    injection_indicators: list[str] = Field(default_factory=list)


class PackedIngestBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_index: int = Field(ge=1)
    idempotency_key: str = Field(min_length=8, max_length=128)
    serialized_bytes: int = Field(gt=0, le=SAFE_MCP_ENVELOPE_MAX_BYTES)
    args: dict[str, Any]
    doc_codes: list[str]


def _sanitize_filename(raw_filename: str) -> str:
    base = Path(raw_filename or "").name.strip()
    if not base:
        raise DocumentParseError(
            status_code=400,
            error_code="INVALID_FILENAME",
            message="Uploaded file must include a valid filename.",
        )
    return base[:128]


def _derive_doc_code_prefix(
    source_filename: str,
    raw_bytes: bytes,
    explicit_prefix: str | None,
) -> str:
    if explicit_prefix and explicit_prefix.strip():
        candidate = explicit_prefix.strip()
        if not _DOC_PREFIX_RE.fullmatch(candidate):
            raise DocumentParseError(
                status_code=400,
                error_code="INVALID_DOC_CODE_PREFIX",
                message="doc_code_prefix must match ^[A-Za-z0-9][A-Za-z0-9._-]{1,47}$.",
            )
        return candidate

    stem = _SAFE_TOKEN_RE.sub("-", Path(source_filename).stem).strip("-_").upper()[:20] or "UPLOAD"
    digest = hashlib.sha256(raw_bytes).hexdigest()[:8].upper()
    return f"DOC-{stem}-{digest}"[:48]


def _derive_title(source_filename: str, explicit_title: str | None) -> str:
    if explicit_title and explicit_title.strip():
        cleaned = re.sub(r"\s+", " ", explicit_title).strip()
        return cleaned[:200]
    stem = re.sub(r"[_-]+", " ", Path(source_filename).stem).strip() or source_filename
    return stem[:200]


def _validate_magic_bytes(file_type: SupportedFileType, raw_bytes: bytes) -> None:
    if file_type == "pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise DocumentParseError(
                status_code=400,
                error_code="INVALID_MAGIC_BYTES",
                message="File extension is .pdf but magic bytes do not match %PDF-.",
            )
        return

    if file_type == "xlsx":
        if not raw_bytes.startswith(b"PK\x03\x04"):
            raise DocumentParseError(
                status_code=400,
                error_code="INVALID_MAGIC_BYTES",
                message="File extension is .xlsx but magic bytes do not match ZIP/OOXML (PK).",
            )
        _validate_xlsx_zip_safety(raw_bytes)
        return

    # Plaintext / CSV / Markdown must not carry executable, PDF, archive, or NUL binary bytes.
    if (
        raw_bytes.startswith(b"%PDF-")
        or raw_bytes.startswith(b"PK\x03\x04")
        or raw_bytes.startswith(b"PK\x05\x06")
        or raw_bytes.startswith(b"MZ")
        or raw_bytes.startswith(b"\x7fELF")
        or b"\x00" in raw_bytes
    ):
        raise DocumentParseError(
            status_code=400,
            error_code="INVALID_MAGIC_BYTES",
            message=f"Binary or executable signature detected inside .{file_type} upload.",
        )


def _validate_xlsx_zip_safety(raw_bytes: bytes) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            infos = zf.infolist()
            if len(infos) == 0 or len(infos) > MAX_ZIP_ENTRIES:
                raise DocumentParseError(
                    status_code=400,
                    error_code="ZIP_BOMB_REJECTED",
                    message=f"XLSX archive entry count out of safe bounds ({len(infos)}).",
                )
            total_uncompressed = 0
            has_content_types = False
            for info in infos:
                lower_name = info.filename.lower().replace("\\", "/")
                if lower_name.startswith("/") or ".." in lower_name.split("/"):
                    raise DocumentParseError(
                        status_code=400,
                        error_code="MALFORMED_DOCUMENT",
                        message="XLSX archive contains unsafe path traversal entry.",
                    )
                if "vbaproject" in lower_name or lower_name.endswith(".bin"):
                    raise DocumentParseError(
                        status_code=400,
                        error_code="MACRO_WORKBOOK_REJECTED",
                        message="Macro-enabled workbook binary detected; VBA/macros are forbidden.",
                    )
                if lower_name == "[content_types].xml":
                    has_content_types = True
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise DocumentParseError(
                        status_code=400,
                        error_code="ZIP_BOMB_REJECTED",
                        message="XLSX uncompressed size exceeds 25 MB safety limit.",
                    )
                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                    raise DocumentParseError(
                        status_code=400,
                        error_code="ZIP_BOMB_REJECTED",
                        message="XLSX archive compression ratio exceeds safe threshold.",
                    )
            if not has_content_types:
                raise DocumentParseError(
                    status_code=400,
                    error_code="MALFORMED_DOCUMENT",
                    message="Archive is missing [Content_Types].xml OOXML manifest.",
                )
    except DocumentParseError:
        raise
    except zipfile.BadZipFile as exc:
        raise DocumentParseError(
            status_code=400,
            error_code="MALFORMED_DOCUMENT",
            message=f"Malformed XLSX archive: {exc}",
        ) from exc


def _extract_pdf_text(raw_bytes: bytes) -> str:
    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
        if reader.is_encrypted:
            raise DocumentParseError(
                status_code=400,
                error_code="MALFORMED_DOCUMENT",
                message="Encrypted PDFs are rejected; upload an unencrypted PDF.",
            )
        if len(reader.pages) > MAX_PDF_PAGES:
            raise DocumentParseError(
                status_code=400,
                error_code="MALFORMED_DOCUMENT",
                message=f"PDF page count {len(reader.pages)} exceeds {MAX_PDF_PAGES} page cap.",
            )
        sections: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            text = (page.extract_text() or "").strip()
            if text:
                sections.append(f"[Page {idx}]\n{text}")
        combined = "\n\n".join(sections).strip()
        if not combined:
            raise DocumentParseError(
                status_code=400,
                error_code="EMPTY_DOCUMENT",
                message="PDF contains no extractable text.",
            )
        return combined
    except DocumentParseError:
        raise
    except Exception as exc:
        raise DocumentParseError(
            status_code=400,
            error_code="MALFORMED_DOCUMENT",
            message=f"Failed to parse PDF document: {exc}",
        ) from exc


def _extract_xlsx_text(raw_bytes: bytes) -> str:
    wb = None
    try:
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
        lines: list[str] = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            lines.append(f"[Sheet: {sheet_name}]")
            header: list[str] | None = None
            for row_idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
                cells = [str(cell).strip() if cell is not None else "" for cell in row]
                if not any(cells):
                    continue
                if header is None and row_idx == 1:
                    header = cells
                    lines.append("Columns: " + " | ".join(cells))
                    continue
                if header and len(header) == len(cells):
                    paired = [f"{h}={v}" for h, v in zip(header, cells, strict=True) if v]
                    if paired:
                        lines.append(" | ".join(paired))
                else:
                    lines.append(" | ".join(c for c in cells if c))
        combined = "\n".join(lines).strip()
        if not combined:
            raise DocumentParseError(
                status_code=400,
                error_code="EMPTY_DOCUMENT",
                message="XLSX workbook contains no non-empty cells.",
            )
        return combined
    except DocumentParseError:
        raise
    except Exception as exc:
        raise DocumentParseError(
            status_code=400,
            error_code="MALFORMED_DOCUMENT",
            message=f"Failed to parse XLSX workbook: {exc}",
        ) from exc
    finally:
        if wb is not None:
            wb.close()


def _extract_csv_text(raw_bytes: bytes) -> tuple[str, str | None]:
    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DocumentParseError(
            status_code=400,
            error_code="MALFORMED_DOCUMENT",
            message=f"CSV file must be valid UTF-8 text: {exc}",
        ) from exc

    rows = list(csv.reader(io.StringIO(decoded)))
    non_empty = [[cell.strip() for cell in row] for row in rows if any(c.strip() for c in row)]
    if not non_empty:
        raise DocumentParseError(
            status_code=400,
            error_code="EMPTY_DOCUMENT",
            message="CSV file contains no readable rows.",
        )

    header = non_empty[0]
    header_line = "Columns: " + " | ".join(header) if len(non_empty) > 1 else None
    lines: list[str] = []
    start_idx = 1 if len(non_empty) > 1 else 0
    for row in non_empty[start_idx:]:
        if len(non_empty) > 1 and len(header) == len(row):
            paired = [f"{h}={v}" for h, v in zip(header, row, strict=True) if v]
            if paired:
                lines.append(" | ".join(paired))
        else:
            joined = " | ".join(c for c in row if c)
            if joined:
                lines.append(joined)

    if not lines:
        lines.append(" | ".join(header))
    return "\n".join(lines), header_line


def _extract_plain_text(raw_bytes: bytes) -> str:
    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DocumentParseError(
            status_code=400,
            error_code="MALFORMED_DOCUMENT",
            message=f"Text/Markdown file must be valid UTF-8: {exc}",
        ) from exc
    if not decoded.strip():
        raise DocumentParseError(
            status_code=400,
            error_code="EMPTY_DOCUMENT",
            message="Uploaded text file is empty.",
        )
    return decoded


def _split_text_into_chunks(
    text: str,
    *,
    max_chars: int = DEFAULT_CHUNK_CHAR_LIMIT,
    overlap_chars: int = DEFAULT_CHUNK_OVERLAP,
    prefix_header: str | None = None,
) -> list[str]:
    safe_limit = min(max_chars, MAX_SCHEMA_CONTENT_CHARS - (len(prefix_header) + 2 if prefix_header else 0))
    if safe_limit < 200:
        safe_limit = 200

    units = [line.strip() for line in text.split("\n") if line.strip()]
    chunks: list[str] = []
    current_parts: list[str] = []
    current_len = 0

    for unit in units:
        if len(unit) > safe_limit:
            # Flush pending before splitting oversized line on word boundaries.
            if current_parts:
                chunks.append("\n".join(current_parts))
                current_parts = []
                current_len = 0
            words = unit.split(" ")
            buf: list[str] = []
            buf_len = 0
            for word in words:
                add_len = len(word) + (1 if buf else 0)
                if buf and buf_len + add_len > safe_limit:
                    chunks.append(" ".join(buf))
                    buf = [word[:safe_limit]]
                    buf_len = len(buf[0])
                elif len(word) > safe_limit:
                    for pos in range(0, len(word), safe_limit):
                        chunks.append(word[pos : pos + safe_limit])
                else:
                    buf.append(word)
                    buf_len += add_len
            if buf:
                chunks.append(" ".join(buf))
            continue

        add_len = len(unit) + (1 if current_parts else 0)
        if current_parts and current_len + add_len > safe_limit:
            flushed = "\n".join(current_parts)
            chunks.append(flushed)
            # Small line-tail overlap for cross-chunk context continuity when not header-prefixed.
            if overlap_chars > 0 and current_parts and len(current_parts[-1]) <= overlap_chars:
                current_parts = [current_parts[-1], unit]
                current_len = len(current_parts[0]) + 1 + len(unit)
            else:
                current_parts = [unit]
                current_len = len(unit)
        else:
            current_parts.append(unit)
            current_len += add_len

    if current_parts:
        chunks.append("\n".join(current_parts))

    if prefix_header:
        return [f"{prefix_header}\n{chunk}" for chunk in chunks]
    return chunks


def parse_and_chunk_document(
    *,
    filename: str,
    raw_bytes: bytes,
    max_upload_bytes: int,
    doc_code_prefix: str | None = None,
    title: str | None = None,
    chunk_char_limit: int = DEFAULT_CHUNK_CHAR_LIMIT,
) -> ParsedDocument:
    """
    Validate file extension + magic bytes + size bounds, safely extract text locally,
    split into grounded chunks, and screen every chunk for indirect prompt injections.
    """
    safe_name = _sanitize_filename(filename)
    if len(raw_bytes) == 0:
        raise DocumentParseError(
            status_code=400,
            error_code="EMPTY_DOCUMENT",
            message="Uploaded file is 0 bytes.",
        )
    if len(raw_bytes) > max_upload_bytes:
        raise DocumentParseError(
            status_code=413,
            error_code="FILE_TOO_LARGE",
            message=f"Uploaded file ({len(raw_bytes)} bytes) exceeds {max_upload_bytes} byte cap.",
        )

    suffix = Path(safe_name).suffix.lower()
    if suffix in _MACRO_OR_EXECUTABLE_SUFFIXES:
        raise DocumentParseError(
            status_code=400,
            error_code="MACRO_WORKBOOK_REJECTED" if suffix.startswith(".xl") else "UNSUPPORTED_FILE_TYPE",
            message=f"File extension '{suffix}' is explicitly forbidden (macros/executables blocked).",
        )
    file_type = ALLOWED_EXTENSIONS.get(suffix)
    if file_type is None:
        raise DocumentParseError(
            status_code=400,
            error_code="UNSUPPORTED_FILE_TYPE",
            message=f"Unsupported file extension '{suffix or '<none>'}'. Allowed: .pdf, .csv, .xlsx, .txt, .md.",
        )

    _validate_magic_bytes(file_type, raw_bytes)

    prefix_header: str | None = None
    if file_type == "pdf":
        raw_text = _extract_pdf_text(raw_bytes)
    elif file_type == "xlsx":
        raw_text = _extract_xlsx_text(raw_bytes)
    elif file_type == "csv":
        raw_text, prefix_header = _extract_csv_text(raw_bytes)
    else:
        raw_text = _extract_plain_text(raw_bytes)

    resolved_prefix = _derive_doc_code_prefix(safe_name, raw_bytes, doc_code_prefix)
    resolved_title = _derive_title(safe_name, title)

    raw_chunks = _split_text_into_chunks(
        raw_text,
        max_chars=chunk_char_limit,
        prefix_header=prefix_header,
    )
    if len(raw_chunks) > 250:
        raise DocumentParseError(
            status_code=400,
            error_code="DOCUMENT_TOO_MANY_CHUNKS",
            message=f"Document produced {len(raw_chunks)} chunks (max 250 per upload).",
        )

    parsed_chunks: list[ParsedChunk] = []
    doc_indicators: list[str] = []
    total_chars = 0

    for idx, raw_chunk in enumerate(raw_chunks):
        try:
            screened = screen_document_content(raw_chunk)
        except ValueError as exc:
            raise DocumentParseError(
                status_code=400,
                error_code="EMPTY_DOCUMENT",
                message=f"Chunk {idx} empty after control-character sanitization: {exc}",
            ) from exc

        doc_code = f"{resolved_prefix}-C{idx + 1:03d}"[:64]
        chunk_title = (
            resolved_title
            if len(raw_chunks) == 1
            else f"{resolved_title[:220]} (Part {idx + 1}/{len(raw_chunks)})"
        )
        content = screened.sanitized_text[:MAX_SCHEMA_CONTENT_CHARS]
        total_chars += len(content)
        for ind in screened.indicators:
            if ind not in doc_indicators:
                doc_indicators.append(ind)

        parsed_chunks.append(
            ParsedChunk(
                chunk_index=idx,
                doc_code=doc_code,
                title=chunk_title,
                content=content,
                injection_flagged=screened.injection_detected,
                injection_indicators=screened.indicators,
            )
        )

    return ParsedDocument(
        source_filename=safe_name,
        file_type=file_type,
        doc_code_prefix=resolved_prefix,
        title=resolved_title,
        total_chars=total_chars,
        chunks=parsed_chunks,
        injection_flagged=len(doc_indicators) > 0,
        injection_indicators=doc_indicators,
    )


def _build_batch_envelope(
    *,
    tenant_id: str,
    branch_id: str,
    idempotency_key: str,
    shadow_mode: bool,
    parsed: ParsedDocument,
    required_tier: int,
    classification: str,
    reason: str,
    chunk_dicts: Sequence[dict[str, Any]],
) -> tuple[dict[str, Any], int]:
    args: dict[str, Any] = {
        "action": "ingest",
        "doc_code_prefix": parsed.doc_code_prefix,
        "title": parsed.title,
        "source_filename": parsed.source_filename,
        "file_type": parsed.file_type,
        "required_tier": required_tier,
        "classification": classification,
        "reason": reason[:256],
        "chunks": list(chunk_dicts),
    }
    envelope = {
        "invocation_id": "00000000-0000-4000-8000-000000000000",
        "tool_name": "erp.docs.ingest",
        "risk_class": 1,
        "tenant_id": tenant_id,
        "branch_id": branch_id,
        "actor_sub": "actor_placeholder_sub_for_size_budget",
        "actor_tier": 3,
        "obo_token_jti": "00000000-0000-4000-8000-000000000000",
        "shadow_mode": shadow_mode,
        "idempotency_key": idempotency_key,
        "args": args,
        "issued_at": "2026-12-31T00:00:00+00:00",
    }
    byte_len = len(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    return args, byte_len


def _derive_batch_idempotency_key(base_key: str, batch_index: int, multi_batch: bool) -> str:
    if not multi_batch:
        return base_key
    suffix = f":b{batch_index}"
    max_prefix = 128 - len(suffix)
    return f"{base_key[:max_prefix]}{suffix}"


def pack_ingestion_batches(
    *,
    parsed: ParsedDocument,
    embeddings: Sequence[list[float]],
    tenant_id: str,
    branch_id: str,
    required_tier: int,
    classification: str,
    reason: str,
    base_idempotency_key: str,
    shadow_mode: bool,
    max_envelope_bytes: int = SAFE_MCP_ENVELOPE_MAX_BYTES,
    max_chunks_per_batch: int = MAX_CHUNKS_PER_MCP_BATCH,
) -> list[PackedIngestBatch]:
    """
    Dynamically pack document chunks + 384-d embeddings into mcp-erp batches where EVERY
    JSON invocation stays strictly <= 52_000 bytes (safely under mcp-erp's 65_536-byte cap)
    and at most 5 chunks per call, assigning deterministic `:bN` keys for multi-batch uploads.
    """
    if len(parsed.chunks) != len(embeddings):
        raise ValueError("Chunk count and embedding count must match for batch packing.")

    chunk_payloads: list[dict[str, Any]] = []
    for chunk, emb in zip(parsed.chunks, embeddings, strict=True):
        chunk_payloads.append(
            {
                "chunk_index": chunk.chunk_index,
                "doc_code": chunk.doc_code,
                "title": chunk.title,
                "content": chunk.content,
                "embedding": emb,
                "injection_flagged": chunk.injection_flagged,
            }
        )

    raw_batches: list[list[dict[str, Any]]] = []
    current_group: list[dict[str, Any]] = []
    probe_key = _derive_batch_idempotency_key(base_idempotency_key, 99, True)

    for item in chunk_payloads:
        candidate = [*current_group, item]
        _, byte_len = _build_batch_envelope(
            tenant_id=tenant_id,
            branch_id=branch_id,
            idempotency_key=probe_key,
            shadow_mode=shadow_mode,
            parsed=parsed,
            required_tier=required_tier,
            classification=classification,
            reason=reason,
            chunk_dicts=candidate,
        )
        if current_group and (
            len(candidate) > max_chunks_per_batch or byte_len > max_envelope_bytes
        ):
            raw_batches.append(current_group)
            current_group = [item]
        else:
            current_group = candidate

        # Verify single-chunk ceiling even alone.
        if len(current_group) == 1:
            _, single_bytes = _build_batch_envelope(
                tenant_id=tenant_id,
                branch_id=branch_id,
                idempotency_key=probe_key,
                shadow_mode=shadow_mode,
                parsed=parsed,
                required_tier=required_tier,
                classification=classification,
                reason=reason,
                chunk_dicts=current_group,
            )
            if single_bytes > max_envelope_bytes:
                raise DocumentParseError(
                    status_code=400,
                    error_code="CHUNK_PAYLOAD_TOO_LARGE",
                    message=f"Single chunk envelope ({single_bytes} bytes) exceeds {max_envelope_bytes} cap.",
                )

    if current_group:
        raw_batches.append(current_group)

    multi_batch = len(raw_batches) > 1
    packed: list[PackedIngestBatch] = []
    for batch_idx, group in enumerate(raw_batches, start=1):
        batch_key = _derive_batch_idempotency_key(base_idempotency_key, batch_idx, multi_batch)
        args, byte_len = _build_batch_envelope(
            tenant_id=tenant_id,
            branch_id=branch_id,
            idempotency_key=batch_key,
            shadow_mode=shadow_mode,
            parsed=parsed,
            required_tier=required_tier,
            classification=classification,
            reason=reason,
            chunk_dicts=group,
        )
        packed.append(
            PackedIngestBatch(
                batch_index=batch_idx,
                idempotency_key=batch_key,
                serialized_bytes=byte_len,
                args=args,
                doc_codes=[str(c["doc_code"]) for c in group],
            )
        )
    return packed
