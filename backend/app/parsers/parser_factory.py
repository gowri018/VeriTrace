from app.parsers.base_parser import BaseParser
from app.parsers.csv_parser import CSVParser
from app.parsers.evtx_parser import EVTXParser
from app.parsers.json_parser import JSONParser
from app.parsers.text_log_parser import TextLogParser
from app.parsers.xml_parser import XMLEventParser

PARSER_VERSION = "1.2.0"

_PARSERS: dict[str, type[BaseParser]] = {
    ".json": JSONParser,
    ".jsonl": JSONParser,
    ".csv": CSVParser,
    ".txt": TextLogParser,
    ".log": TextLogParser,
    ".xml": XMLEventParser,
    ".evtx": EVTXParser,
}

PARSER_CAPABILITIES = [
    {
        "extension": ".json",
        "format": "JSON / JSON Array",
        "support_level": "supported",
        "notes": "Full normalized extraction with malformed-record rejection tracking.",
    },
    {
        "extension": ".jsonl",
        "format": "JSON Lines (NDJSON)",
        "support_level": "supported",
        "notes": "Line-delimited JSON event streams; per-line parse error capture.",
    },
    {
        "extension": ".csv",
        "format": "CSV Logs",
        "support_level": "supported",
        "notes": "Header-mapped CSV log exports (timestamp, host, user, process, IP, command_line).",
    },
    {
        "extension": ".xml",
        "format": "Sysmon / Windows Event XML",
        "support_level": "supported",
        "notes": "Parses `<Event>` XML exports safely with DOCTYPE/ENTITY XXE rejection.",
    },
    {
        "extension": ".evtx",
        "format": "Windows Event Log Binary (.evtx)",
        "support_level": "supported",
        "notes": "Binary EVTX extraction via python-evtx (`ElfFile` signature verified).",
    },
    {
        "extension": ".txt / .log",
        "format": "Plain-Text Syslog / Auth Logs",
        "support_level": "partially_supported",
        "notes": "Pattern-based syslog/auth line normalization; unstructured binary payloads are rejected.",
    },
    {
        "extension": ".pcap / .mem / .exe / .dll",
        "format": "Packet Captures / Memory Dumps / Executables",
        "support_level": "unsupported",
        "notes": "Rejected on upload; TRACE never executes uploaded binaries or malware.",
    },
]


def get_parser_for_extension(extension: str) -> BaseParser:
    """Selects the correct parser based on file extension. Raises ValueError
    for unsupported types so callers can return a clean 400 to the client."""
    extension = extension.lower()
    parser_cls = _PARSERS.get(extension)
    if parser_cls is None:
        raise ValueError(f"Unsupported file extension: {extension}")
    return parser_cls()
