"""Zero-buffer streaming `multipart/form-data` summary tap (never buffers file contents)."""

from __future__ import annotations

import json
import re
from typing import Any, Optional, Union
from urllib.parse import unquote

_BOUNDARY_RE = re.compile(rb'boundary=(?:"([^"]+)"|([^;\s]+))', re.IGNORECASE)
_CD_PARAM_RE = re.compile(rb';\s*([a-zA-Z0-9_-]+\*?)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;\s]+))')

_STATE_PREAMBLE = 0
_STATE_HEADERS = 1
_STATE_BODY_TEXT = 2
_STATE_BODY_FILE = 3
_STATE_DONE = 4

DEFAULT_MAX_MULTIPART_FIELDS = 64
DEFAULT_MAX_MULTIPART_FILES = 64
DEFAULT_MAX_MULTIPART_VALUE_BYTES = 256
DEFAULT_MAX_MULTIPART_HEADER_BYTES = 8192
MAX_MULTIPART_SUMMARY_JSON_BYTES = 16384


def extract_multipart_boundary(content_type_raw: Union[bytes, str]) -> Optional[bytes]:
    """Extract the `boundary` token from a `multipart/form-data` Content-Type header."""
    if not content_type_raw:
        return None
    raw = (
        content_type_raw
        if isinstance(content_type_raw, bytes)
        else content_type_raw.encode("latin-1", errors="replace")
    )
    if b"multipart/form-data" not in raw.lower():
        return None
    m = _BOUNDARY_RE.search(raw)
    if not m:
        return None
    token = m.group(1) or m.group(2)
    if not token or len(token) > 200:
        return None
    return token


def _decode_rfc5987(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    parts = text.split("'", 2)
    if len(parts) == 3:
        charset, _lang, encoded = parts
        try:
            return unquote(encoded, encoding=charset or "utf-8", errors="replace")
        except LookupError:
            return unquote(encoded, encoding="utf-8", errors="replace")
    return unquote(text, errors="replace")


def _parse_part_headers(header_block: bytes) -> tuple[str, Optional[str], Optional[str]]:
    """Return `(field_name, filename_or_none, content_type_or_none)` from one part's headers."""
    field_name = ""
    filename: Optional[str] = None
    filename_ext: Optional[str] = None
    part_ct: Optional[str] = None

    for line in header_block.splitlines():
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        kl = k.strip().lower()
        vs = v.strip()
        if kl == b"content-disposition":
            for m in _CD_PARAM_RE.finditer(b";" + vs):
                pkey = m.group(1).lower()
                pval_raw = m.group(2) if m.group(2) is not None else m.group(3)
                if m.group(2) is not None and b"\\" in pval_raw:
                    pval_raw = re.sub(rb"\\(.)", rb"\1", pval_raw)
                if pkey == b"name":
                    field_name = pval_raw.decode("utf-8", errors="replace")
                elif pkey == b"filename":
                    filename = pval_raw.decode("utf-8", errors="replace")
                elif pkey == b"filename*":
                    filename_ext = _decode_rfc5987(pval_raw)
        elif kl == b"content-type":
            part_ct = vs.decode("latin-1", errors="replace").strip()

    return field_name, (filename_ext if filename_ext is not None else filename), part_ct


class MultipartSummaryTap:
    """Streaming `multipart/form-data` boundary scanner that counts file bytes without buffering."""

    def __init__(
        self,
        boundary: bytes,
        *,
        include_values: bool = False,
        max_fields: int = DEFAULT_MAX_MULTIPART_FIELDS,
        max_files: int = DEFAULT_MAX_MULTIPART_FILES,
        max_value_bytes: int = DEFAULT_MAX_MULTIPART_VALUE_BYTES,
        max_header_bytes: int = DEFAULT_MAX_MULTIPART_HEADER_BYTES,
    ) -> None:
        self._dash_boundary = b"--" + boundary
        self._include_values = include_values
        self._max_fields = max(0, int(max_fields))
        self._max_files = max(0, int(max_files))
        self._max_value_bytes = max(0, int(max_value_bytes))
        self._max_header_bytes = max(256, int(max_header_bytes))

        self._state = _STATE_PREAMBLE
        self._buf = bytearray()
        self._header_overflow = False

        # Current part metadata
        self._cur_name = ""
        self._cur_filename: Optional[str] = None
        self._cur_ct: Optional[str] = None
        self._cur_size = 0
        self._cur_text = bytearray()
        self._cur_text_truncated = False

        # Accumulated summary
        self._field_names: list[str] = []
        self._field_values: dict[str, str] = {}
        self._field_count = 0
        self._fields_truncated = False
        self._files: list[dict[str, Any]] = []
        self._file_count = 0
        self._files_truncated = False
        self._total_file_bytes = 0

    def _start_part(self, header_block: bytes) -> None:
        name, filename, part_ct = _parse_part_headers(header_block)
        self._cur_name = name
        self._cur_filename = filename
        self._cur_ct = part_ct
        self._cur_size = 0
        self._cur_text.clear()
        self._cur_text_truncated = False
        self._state = _STATE_BODY_FILE if filename is not None else _STATE_BODY_TEXT

    def _finish_part(self) -> None:
        if self._cur_filename is not None:
            self._file_count += 1
            self._total_file_bytes += self._cur_size
            if len(self._files) < self._max_files:
                entry: dict[str, Any] = {
                    "field": self._cur_name,
                    "filename": self._cur_filename,
                    "size": self._cur_size,
                }
                if self._cur_ct:
                    entry["content_type"] = self._cur_ct
                self._files.append(entry)
            else:
                self._files_truncated = True
        else:
            self._field_count += 1
            if self._include_values:
                if len(self._field_values) < self._max_fields:
                    val = self._cur_text.decode("utf-8", errors="replace")
                    if self._cur_text_truncated:
                        val += "...(truncated)"
                    key = self._cur_name
                    if key in self._field_values:
                        # Avoid silently dropping duplicate keys by suffixing cleanly.
                        idx = 2
                        while f"{key}#{idx}" in self._field_values:
                            idx += 1
                        key = f"{key}#{idx}"
                    self._field_values[key] = val
                else:
                    self._fields_truncated = True
            else:
                if len(self._field_names) < self._max_fields:
                    self._field_names.append(self._cur_name)
                else:
                    self._fields_truncated = True

        self._cur_name = ""
        self._cur_filename = None
        self._cur_ct = None
        self._cur_size = 0
        self._cur_text.clear()
        self._cur_text_truncated = False

    def _record_body_bytes(self, data: bytes) -> None:
        if not data:
            return
        self._cur_size += len(data)
        if self._state == _STATE_BODY_TEXT and self._include_values:
            rem = self._max_value_bytes - len(self._cur_text)
            if rem > 0:
                piece = data[:rem]
                self._cur_text.extend(piece)
                if len(data) > rem:
                    self._cur_text_truncated = True
            else:
                self._cur_text_truncated = True

    def _consume_boundary_suffix(self, after_idx: int) -> Optional[int]:
        """Inspect the 1-2 bytes immediately following `self._dash_boundary`.

        Returns the next byte index after the boundary line ending, `-1` if EOF epilogue (`--`),
        or `None` if more bytes are needed.
        """
        buf = self._buf
        avail = len(buf) - after_idx
        if avail < 1:
            return None
        b0 = buf[after_idx]
        if b0 == 10:  # '\n'
            return after_idx + 1
        if avail < 2:
            return None
        b1 = buf[after_idx + 1]
        if b0 == 45 and b1 == 45:  # '--' closing boundary
            return -1
        if b0 == 13 and b1 == 10:  # '\r\n'
            return after_idx + 2
        if b0 == 32 or b0 == 9:  # optional linear whitespace before CRLF/LF
            nl = buf.find(b"\n", after_idx)
            if nl == -1:
                return None if avail < 64 else after_idx
            return nl + 1
        # False boundary match inside payload; caller handles fallback.
        return -2

    def append(self, chunk: bytes) -> None:
        if not chunk or self._state == _STATE_DONE:
            return
        self._buf.extend(chunk)
        db = self._dash_boundary
        db_len = len(db)

        while self._state != _STATE_DONE:
            buf = self._buf
            if self._state == _STATE_PREAMBLE:
                idx = buf.find(db)
                if idx == -1:
                    keep = db_len + 2
                    if len(buf) > keep:
                        del buf[:-keep]
                    return
                next_idx = self._consume_boundary_suffix(idx + db_len)
                if next_idx is None:
                    if idx > 0:
                        del buf[:idx]
                    return
                if next_idx == -1:
                    buf.clear()
                    self._state = _STATE_DONE
                    return
                if next_idx == -2:
                    del buf[: idx + db_len]
                    continue
                del buf[:next_idx]
                self._state = _STATE_HEADERS
                self._header_overflow = False
                continue

            if self._state == _STATE_HEADERS:
                sep_crlf = buf.find(b"\r\n\r\n")
                sep_lf = buf.find(b"\n\n")
                if sep_crlf != -1 and (sep_lf == -1 or sep_crlf < sep_lf):
                    sep_idx, sep_len = sep_crlf, 4
                elif sep_lf != -1:
                    sep_idx, sep_len = sep_lf, 2
                else:
                    if len(buf) > self._max_header_bytes:
                        # Avoid unbounded memory on malformed headers.
                        self._header_overflow = True
                        del buf[:-4]
                    return
                header_block = b"" if self._header_overflow else bytes(buf[:sep_idx])
                del buf[: sep_idx + sep_len]
                self._header_overflow = False
                self._start_part(header_block)
                continue

            # BODY_TEXT or BODY_FILE: scan for `--<boundary>` preceded by `\r\n` or `\n`.
            idx = buf.find(db)
            if idx == -1:
                # Keep tail so a split `\r\n--<boundary>` across chunks is never missed.
                keep = db_len + 4
                flush_len = len(buf) - keep
                if flush_len > 0:
                    self._record_body_bytes(bytes(buf[:flush_len]))
                    del buf[:flush_len]
                return

            next_idx = self._consume_boundary_suffix(idx + db_len)
            if next_idx is None:
                # Keep from `idx - 2` so preceding CRLF is preserved until next chunk arrives.
                safe_flush = max(0, idx - 2)
                if safe_flush > 0:
                    self._record_body_bytes(bytes(buf[:safe_flush]))
                    del buf[:safe_flush]
                return
            if next_idx == -2:
                # Not a real boundary (e.g. body text contained `--<boundary>xyz`).
                self._record_body_bytes(bytes(buf[: idx + db_len]))
                del buf[: idx + db_len]
                continue

            # Confirm real preceding line break (`\r\n` or `\n`) or start-of-body (`idx == 0`).
            body_end = idx
            if idx >= 2 and buf[idx - 2] == 13 and buf[idx - 1] == 10:
                body_end = idx - 2
            elif idx >= 1 and buf[idx - 1] == 10:
                body_end = idx - 1
            elif idx != 0:
                # Boundary bytes occurred mid-line without preceding newline: part of body.
                self._record_body_bytes(bytes(buf[: idx + db_len]))
                del buf[: idx + db_len]
                continue

            self._record_body_bytes(bytes(buf[:body_end]))
            self._finish_part()
            if next_idx == -1:
                buf.clear()
                self._state = _STATE_DONE
                return
            del buf[:next_idx]
            self._state = _STATE_HEADERS

    def finish(self) -> Optional[dict[str, Any]]:
        """Finalize and return a JSON-serializable summary dict, or `None` if empty."""
        if self._state in (_STATE_BODY_TEXT, _STATE_BODY_FILE):
            if self._buf:
                self._record_body_bytes(bytes(self._buf))
                self._buf.clear()
            self._finish_part()
            self._state = _STATE_DONE

        if self._field_count == 0 and self._file_count == 0:
            return None

        summary: dict[str, Any] = {
            "field_count": self._field_count,
            "file_count": self._file_count,
            "total_file_bytes": self._total_file_bytes,
        }
        if self._include_values:
            summary["fields"] = self._field_values
        else:
            summary["fields"] = self._field_names
        if self._fields_truncated:
            summary["fields_truncated"] = True
        if self._files:
            summary["files"] = self._files
        if self._files_truncated:
            summary["files_truncated"] = True
        return summary

    def finish_json_bytes(self) -> tuple[Optional[bytes], Optional[str]]:
        """Return `(json_bytes, short_summary_tag)` ready for `fast-logd` off-GIL redaction."""
        summary = self.finish()
        if summary is None:
            return (None, None)
        tag = (
            f"[multipart: fields={summary['field_count']} "
            f"files={summary['file_count']}({summary['total_file_bytes']}B)]"
        )
        raw = json.dumps(summary, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return (raw, tag)
