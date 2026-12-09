from app.parsers.base_parser import BaseParser
from app.parsers.csv_parser import CSVParser
from app.parsers.json_parser import JSONParser
from app.parsers.text_log_parser import TextLogParser

_PARSERS: dict[str, type[BaseParser]] = {
    ".json": JSONParser,
    ".csv": CSVParser,
    ".txt": TextLogParser,
    ".log": TextLogParser,
}


def get_parser_for_extension(extension: str) -> BaseParser:
    """Selects the correct parser based on file extension. Raises ValueError
    for unsupported types so callers can return a clean 400 to the client."""
    extension = extension.lower()
    parser_cls = _PARSERS.get(extension)
    if parser_cls is None:
        raise ValueError(f"Unsupported file extension: {extension}")
    return parser_cls()
