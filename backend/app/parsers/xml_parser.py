"""
Safe Windows Event Log / Sysmon XML Parser.

Supports:
  - Single `<Event>...</Event>` or multi-record `<Events><Event>...</Event></Events>` XML
  - Windows Security EventIDs (4624, 4625, 4688, 4698, 4720)
  - Microsoft-Windows-Sysmon EventIDs (1=process_creation, 3=network_connection,
    7=image_load, 11=file_creation, 12/13=registry, 22=dns_query)

Security:
  Explicitly rejects `<!DOCTYPE` and `<!ENTITY` declarations before parsing to prevent
  XXE / billion-laughs XML attacks, and never resolves external resources.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from app.parsers.base_parser import BaseParser, EncodingError, NormalizedEventDraft, ParseResult, decode_text

_EVENT_ID_MAP: dict[str, str] = {
    "1": "process_creation",
    "3": "network_connection",
    "7": "image_load",
    "11": "file_creation",
    "12": "registry_event",
    "13": "registry_event",
    "22": "dns_query",
    "4624": "login_success",
    "4625": "login_failure",
    "4688": "process_creation",
    "4698": "scheduled_task_created",
    "4720": "user_account_created",
}

_UNSAFE_XML_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _parse_hashes_str(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    out: dict[str, str] = {}
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k and v:
                out[k] = v
    return out


def parse_windows_event_element(ev_el: ET.Element, *, location: str) -> NormalizedEventDraft:
    """Convert one `<Event>` element into a NormalizedEventDraft."""
    sys_fields: dict[str, Any] = {}
    data_fields: dict[str, str] = {}

    for child in ev_el:
        tag = _strip_ns(child.tag)
        if tag == "System":
            for sc in child:
                stag = _strip_ns(sc.tag)
                if stag == "Provider":
                    if sc.attrib.get("Name"):
                        sys_fields["Provider"] = sc.attrib["Name"]
                elif stag == "TimeCreated":
                    if sc.attrib.get("SystemTime"):
                        sys_fields["TimeCreated"] = sc.attrib["SystemTime"]
                elif sc.text and sc.text.strip():
                    sys_fields[stag] = sc.text.strip()
        elif tag == "EventData":
            for dc in child:
                name = dc.attrib.get("Name") or _strip_ns(dc.tag)
                val = (dc.text or "").strip()
                if name and val:
                    data_fields[name] = val

    win_event_id = str(sys_fields.get("EventID") or "") or None
    event_type = _EVENT_ID_MAP.get(win_event_id or "", "windows_event")
    provider = sys_fields.get("Provider")
    channel = sys_fields.get("Channel")
    computer = sys_fields.get("Computer") or data_fields.get("WorkstationName")
    ts = sys_fields.get("TimeCreated") or data_fields.get("UtcTime")
    rec_id = sys_fields.get("EventRecordID")

    user = (
        data_fields.get("User")
        or data_fields.get("TargetUserName")
        or data_fields.get("SubjectUserName")
    )
    proc = data_fields.get("Image") or data_fields.get("NewProcessName")
    if proc and "\\" in proc:
        proc_short = proc.rsplit("\\", 1)[-1]
    else:
        proc_short = proc

    parent_proc = data_fields.get("ParentImage") or data_fields.get("ParentProcessName")
    if parent_proc and "\\" in parent_proc:
        parent_short = parent_proc.rsplit("\\", 1)[-1]
    else:
        parent_short = parent_proc

    cmd = data_fields.get("CommandLine")
    src_ip = data_fields.get("SourceIp") or data_fields.get("IpAddress")
    dst_ip = data_fields.get("DestinationIp")
    src_port = BaseParser._get_int(data_fields, "SourcePort")
    dst_port = BaseParser._get_int(data_fields, "DestinationPort")
    protocol = data_fields.get("Protocol")
    file_path = data_fields.get("TargetFilename") or data_fields.get("ObjectName")
    hashes = _parse_hashes_str(data_fields.get("Hashes"))

    return NormalizedEventDraft(
        timestamp=ts,
        event_type=event_type,
        host=computer,
        user=user,
        source_ip=src_ip,
        destination_ip=dst_ip,
        source_port=src_port,
        destination_port=dst_port,
        protocol=protocol,
        process_name=proc_short,
        parent_process=parent_short,
        command_line=cmd,
        file_path=file_path,
        hashes=hashes,
        event_id=win_event_id,
        provider=provider,
        log_source=channel,
        raw_event_id=rec_id or location,
        raw_event={"system": sys_fields, "event_data": data_fields},
    )


class XMLEventParser(BaseParser):
    """Parses Sysmon and Windows Event XML documents safely."""

    format_name = "xml"

    def parse(self, raw_bytes: bytes) -> ParseResult:
        result = ParseResult()
        text = decode_text(raw_bytes).strip()
        if not text:
            result.warnings.append("XML file is empty")
            return result

        if _UNSAFE_XML_RE.search(text):
            raise EncodingError("XML contains forbidden DOCTYPE or ENTITY declarations")

        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            result.reject("xml_document", f"Malformed XML: {exc}", raw_fragment=text[:240])
            return result

        root_name = _strip_ns(root.tag)
        if root_name == "Event":
            event_els = [root]
        else:
            event_els = [el for el in root.iter() if _strip_ns(el.tag) == "Event"]

        if not event_els:
            result.warnings.append("XML parsed cleanly but contained no <Event> records")
            return result

        for idx, ev_el in enumerate(event_els):
            try:
                draft = parse_windows_event_element(ev_el, location=f"event {idx}")
                result.accept(draft)
            except Exception as exc:  # noqa: BLE001
                result.reject(f"event {idx}", f"Failed to extract XML event: {exc}")

        return result
