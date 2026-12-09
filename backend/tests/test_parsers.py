"""
Unit tests for the parser layer's `ParseResult` contract: every parser must
report records processed/accepted/rejected plus errors/warnings, and a
malformed record must never silently disappear (see PARSER ARCHITECTURE in
the project spec).
"""
from app.parsers.csv_parser import CSVParser
from app.parsers.json_parser import JSONParser
from app.parsers.text_log_parser import TextLogParser


# ---------------------------------------------------------------- JSON ----
def test_json_parser_handles_array():
    raw = b'[{"timestamp": "2026-01-01T00:00:00", "host": "H1", "user": "u1"}]'
    result = JSONParser().parse(raw)
    assert len(result.events) == 1
    assert result.events[0].host == "H1"
    assert result.records_processed == 1
    assert result.records_accepted == 1
    assert result.records_rejected == 0


def test_json_parser_handles_single_object():
    raw = b'{"host": "H1", "user": "u1"}'
    result = JSONParser().parse(raw)
    assert len(result.events) == 1
    assert result.events[0].host == "H1"


def test_json_parser_reports_malformed_ndjson_lines_instead_of_dropping_them():
    raw = b'{"host": "H1"}\nnot json\n{"host": "H2"}'
    result = JSONParser().parse(raw)
    assert len(result.events) == 2
    assert result.records_processed == 3
    assert result.records_accepted == 2
    assert result.records_rejected == 1
    assert len(result.errors) == 1
    assert result.errors[0].location == "line 2"
    assert "invalid json" in result.errors[0].reason.lower()


def test_json_parser_rejects_non_object_array_entries():
    raw = b'[{"host": "H1"}, "not-an-object", 42]'
    result = JSONParser().parse(raw)
    assert result.records_processed == 3
    assert result.records_accepted == 1
    assert result.records_rejected == 2
    locations = {e.location for e in result.errors}
    assert locations == {"record index 1", "record index 2"}


def test_json_parser_extracts_extended_fields_and_hashes():
    raw = b'{"host": "H1", "src_port": "4444", "dst_port": 8080, "proto": "tcp", "sha256": "abc123"}'
    result = JSONParser().parse(raw)
    event = result.events[0]
    assert event.source_port == 4444
    assert event.destination_port == 8080
    assert event.protocol == "tcp"
    assert event.hashes == {"sha256": "abc123"}


def test_json_parser_empty_file_produces_warning_not_error():
    result = JSONParser().parse(b"")
    assert result.events == []
    assert result.records_processed == 0
    assert result.warnings


# ---------------------------------------------------------------- CSV -----
def test_csv_parser_basic():
    raw = b"timestamp,host,user\n2026-01-01T00:00:00,H1,u1\n"
    result = CSVParser().parse(raw)
    assert len(result.events) == 1
    assert result.events[0].user == "u1"
    assert result.records_processed == 1
    assert result.records_rejected == 0


def test_csv_parser_rejects_rows_with_wrong_column_count():
    raw = b"timestamp,host,user\n2026-01-01T00:00:00,H1,u1\n2026-01-01T00:00:01,H2\n"
    result = CSVParser().parse(raw)
    assert result.records_processed == 2
    assert result.records_accepted == 1
    assert result.records_rejected == 1
    assert result.errors[0].location == "row 3"


def test_csv_parser_rejects_entirely_blank_rows():
    raw = b"timestamp,host,user\n,,\n2026-01-01T00:00:00,H1,u1\n"
    result = CSVParser().parse(raw)
    assert result.records_accepted == 1
    assert result.records_rejected == 1
    assert "empty" in result.errors[0].reason.lower()


def test_csv_parser_no_header_produces_warning():
    result = CSVParser().parse(b"")
    assert result.events == []
    assert result.warnings


# ---------------------------------------------------------------- TXT/LOG -
def test_text_log_parser_extracts_kv_pairs():
    raw = b'2026-01-01T00:00:00 HOST-1 event_type=login_success user=admin'
    result = TextLogParser().parse(raw)
    assert len(result.events) == 1
    assert result.events[0].host == "HOST-1"
    assert result.events[0].user == "admin"
    assert result.records_rejected == 0


def test_text_log_parser_keeps_raw_line_for_unparseable_lines():
    raw = b"this line matches no known pattern at all"
    result = TextLogParser().parse(raw)
    assert len(result.events) == 1
    assert result.events[0].raw_event["raw_line"] == raw.decode()
    # Nothing is silently dropped: the line is still accepted as a record,
    # just with fewer extracted fields.
    assert result.records_rejected == 0


def test_text_log_parser_blank_lines_are_not_counted_as_records():
    raw = b"\n\n2026-01-01T00:00:00 HOST-1 user=admin\n\n"
    result = TextLogParser().parse(raw)
    assert result.records_processed == 1
    assert len(result.events) == 1
