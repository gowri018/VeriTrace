"""
Windows Binary EVTX Parser (powered by `python-evtx`).

Reads binary `.evtx` event logs into inert `NormalizedEventDraft` records via
`XMLEventParser` helper extraction without ever executing file contents.
"""
from __future__ import annotations

import os
import tempfile
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

from app.parsers.base_parser import BaseParser, EncodingError, ParseResult
from app.parsers.xml_parser import _UNSAFE_XML_RE, parse_windows_event_element


class EVTXParser(BaseParser):
    """Parses real Windows `.evtx` binary logs."""

    format_name = "evtx"

    def parse(self, raw_bytes: bytes) -> ParseResult:
        if not raw_bytes.startswith(b"ElfFile\x00"):
            raise EncodingError("File does not have a valid Windows EVTX binary header (ElfFile)")

        result = ParseResult()
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tf:
                tf.write(raw_bytes)
                tmp_path = tf.name

            with Evtx(tmp_path) as log:
                for idx, record in enumerate(log.records()):
                    loc = f"evtx record {idx}"
                    try:
                        xml_str = record.xml()
                        if _UNSAFE_XML_RE.search(xml_str):
                            result.reject(loc, "Record contained unsafe DOCTYPE/ENTITY declaration")
                            continue
                        el = ET.fromstring(xml_str)
                        result.accept(parse_windows_event_element(el, location=loc))
                    except Exception as exc:  # noqa: BLE001
                        result.reject(loc, f"Malformed EVTX record: {exc}")
        except EncodingError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise EncodingError(f"Invalid or corrupted EVTX binary file: {exc}") from exc
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

        return result
