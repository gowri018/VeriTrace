import re

from app.parsers.base_parser import BaseParser, NormalizedEventDraft, ParseResult, decode_text

# Matches common syslog-ish lines, e.g.:
# 2026-01-15T10:04:02 HOST-01 user=admin process=powershell.exe msg="..."
_LINE_RE = re.compile(
    r"^(?P<timestamp>\S+T\S+|\S+\s+\S+)\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_KV_RE = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")


class TextLogParser(BaseParser):
    """
    Best-effort parser for unstructured .txt / .log files. Extracts key=value
    pairs where present and leaves everything else as raw text so nothing is
    silently dropped; the full original line is always kept in raw_event.

    Unlike JSON/CSV, an unstructured log line essentially can't be
    "malformed" - every non-blank line is accepted with whatever fields could
    be extracted from it (which may be none beyond the raw text). Blank
    lines are simply not records at all, so they aren't counted as processed.
    """

    format_name = "text_log"

    def parse(self, raw_bytes: bytes) -> ParseResult:
        result = ParseResult()
        text = decode_text(raw_bytes)  # raises EncodingError on malformed bytes - not caught here
        if not text.strip():
            result.warnings.append("File is empty")
            return result

        any_line = False
        for idx, line in enumerate(text.splitlines()):
            line = line.strip()
            if not line:
                continue
            any_line = True
            result.accept(self._to_draft(line, idx))

        if not any_line:
            result.warnings.append("File contained no non-empty lines")
        return result

    def _to_draft(self, line: str, idx: int) -> NormalizedEventDraft:
        match = _LINE_RE.match(line)
        timestamp = match.group("timestamp") if match else None
        host = match.group("host") if match else None
        rest = match.group("rest") if match else line

        kv = {k.lower(): v.strip('"') for k, v in _KV_RE.findall(rest)}
        g = self._get_first

        return NormalizedEventDraft(
            timestamp=timestamp,
            event_type=kv.get("event_type") or kv.get("type"),
            host=host or g(kv, "host", "hostname"),
            user=g(kv, "user", "username"),
            source_ip=g(kv, "source_ip", "src_ip", "srcip"),
            destination_ip=g(kv, "destination_ip", "dst_ip", "dstip"),
            source_port=self._get_int(kv, "source_port", "src_port", "srcport"),
            destination_port=self._get_int(kv, "destination_port", "dst_port", "dstport"),
            protocol=g(kv, "protocol", "proto"),
            process_name=g(kv, "process", "process_name", "image"),
            parent_process=g(kv, "parent_process", "parentimage"),
            command_line=g(kv, "command_line", "cmd", "msg"),
            file_path=g(kv, "file_path", "filepath"),
            hashes=self._get_hashes(kv),
            event_id=g(kv, "event_id", "eventid"),
            provider=g(kv, "provider"),
            log_source=g(kv, "log_source", "channel", "source"),
            raw_event_id=f"line-{idx}",
            raw_event={"raw_line": line, "parsed_fields": kv},
        )
