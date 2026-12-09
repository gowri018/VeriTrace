import csv
import io

from app.parsers.base_parser import BaseParser, NormalizedEventDraft, ParseResult, decode_text


class CSVParser(BaseParser):
    """Parses CSV exports (e.g. from Windows Event Viewer, EDR exports)."""

    format_name = "csv"

    def parse(self, raw_bytes: bytes) -> ParseResult:
        result = ParseResult()
        text = decode_text(raw_bytes)  # raises EncodingError on malformed bytes - not caught here
        if not text.strip():
            result.warnings.append("File is empty")
            return result

        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            result.warnings.append("CSV file has no header row; nothing to parse")
            return result

        expected_cols = len(reader.fieldnames)
        row_iter = iter(reader)
        row_no = 1  # header is row 1; first data row is row 2
        while True:
            row_no += 1
            try:
                row = next(row_iter)
            except StopIteration:
                break
            except csv.Error as exc:
                result.reject(f"row {row_no}", f"Malformed CSV row: {exc}")
                continue

            # csv.DictReader puts overflow columns under the None key, and
            # fills missing trailing columns with None - both indicate a
            # row that doesn't match the header shape.
            if None in row or any(v is None for v in row.values()):
                result.reject(
                    f"row {row_no}",
                    f"Row has {len(row) if None not in row else 'extra'} field(s), expected {expected_cols}",
                    raw_fragment=str(row),
                )
                continue

            normalized_row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            if not any(normalized_row.values()):
                result.reject(f"row {row_no}", "Row is entirely empty", raw_fragment=str(row))
                continue

            result.accept(self._to_draft(normalized_row))

        return result

    def _to_draft(self, r: dict) -> NormalizedEventDraft:
        g = self._get_first
        return NormalizedEventDraft(
            timestamp=g(r, "timestamp", "time", "ts"),
            event_type=g(r, "event_type", "eventtype", "type"),
            host=g(r, "host", "hostname", "computer"),
            user=g(r, "user", "username"),
            source_ip=g(r, "source_ip", "src_ip", "srcip"),
            destination_ip=g(r, "destination_ip", "dst_ip", "dstip"),
            source_port=self._get_int(r, "source_port", "src_port", "srcport"),
            destination_port=self._get_int(r, "destination_port", "dst_port", "dstport"),
            protocol=g(r, "protocol", "proto"),
            process_name=g(r, "process_name", "process", "image"),
            parent_process=g(r, "parent_process", "parentimage"),
            command_line=g(r, "command_line", "commandline", "cmd"),
            file_path=g(r, "file_path", "filepath"),
            hashes=self._get_hashes(r),
            event_id=g(r, "event_id", "eventid"),
            provider=g(r, "provider", "provider_name"),
            log_source=g(r, "log_source", "channel", "source"),
            raw_event_id=g(r, "id", "event_id"),
            raw_event=r,
        )
