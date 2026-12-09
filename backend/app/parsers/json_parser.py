import json

from app.parsers.base_parser import BaseParser, NormalizedEventDraft, ParseResult, decode_text


class JSONParser(BaseParser):
    """
    Accepts either a JSON array of event objects, a single JSON event object,
    or newline-delimited JSON (one object per line, a common SIEM export
    format). Every record that isn't a usable JSON object is reported as a
    rejected record with its location, never silently dropped.
    """

    format_name = "json"

    def parse(self, raw_bytes: bytes) -> ParseResult:
        result = ParseResult()
        text = decode_text(raw_bytes).strip()  # raises EncodingError on malformed bytes - not caught here
        if not text:
            result.warnings.append("File is empty")
            return result

        # First try: the whole file is one JSON document (array or object).
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None

        if isinstance(parsed, list):
            for idx, record in enumerate(parsed):
                self._handle_record(result, record, location=f"record index {idx}")
            return result

        if isinstance(parsed, dict):
            self._handle_record(result, parsed, location="record index 0")
            return result

        # Fall back to NDJSON: one JSON object per line.
        any_line = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            any_line = True
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                result.reject(f"line {line_no}", f"Invalid JSON: {exc.msg}", raw_fragment=line)
                continue
            self._handle_record(result, obj, location=f"line {line_no}")

        if not any_line:
            result.warnings.append("File contained no JSON array/object and no non-empty NDJSON lines")

        return result

    def _handle_record(self, result: ParseResult, record, location: str) -> None:
        if not isinstance(record, dict):
            result.reject(location, f"Expected a JSON object, got {type(record).__name__}", raw_fragment=str(record))
            return
        result.accept(self._to_draft(record))

    def _to_draft(self, r: dict) -> NormalizedEventDraft:
        g = self._get_first
        return NormalizedEventDraft(
            timestamp=g(r, "timestamp", "time", "ts", "@timestamp"),
            event_type=g(r, "event_type", "eventType", "type"),
            host=g(r, "host", "hostname", "computer"),
            user=g(r, "user", "username", "user_name"),
            source_ip=g(r, "source_ip", "src_ip", "srcip"),
            destination_ip=g(r, "destination_ip", "dst_ip", "dstip"),
            source_port=self._get_int(r, "source_port", "src_port", "srcport"),
            destination_port=self._get_int(r, "destination_port", "dst_port", "dstport"),
            protocol=g(r, "protocol", "proto"),
            process_name=g(r, "process_name", "process", "image"),
            parent_process=g(r, "parent_process", "parent_process_name", "parentimage"),
            command_line=g(r, "command_line", "commandline", "cmd"),
            file_path=g(r, "file_path", "filepath", "target_filename"),
            hashes=self._get_hashes(r),
            event_id=g(r, "event_id", "eventid", "record_id"),
            provider=g(r, "provider", "provider_name", "source_name"),
            log_source=g(r, "log_source", "channel", "source"),
            raw_event_id=g(r, "id", "event_id", "record_id"),
            raw_event=r,
        )
