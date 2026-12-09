"""Small shared helpers that don't warrant a service of their own."""
from datetime import datetime, timezone


def try_parse_timestamp(value: str | None) -> datetime | None:
    """Best-effort timestamp parsing across common log formats.
    Returns None (rather than raising) so a single bad timestamp
    never crashes an entire evidence upload."""
    if not value:
        return None
    value = value.strip()
    formats = [
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
    ]
    for fmt in formats:
        try:
            parsed = datetime.strptime(value, fmt)
        except ValueError:
            continue
        # Normalise to timezone-aware UTC (naive timestamps are assumed to be UTC)
        # so events can always be compared and stored consistently.
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None
