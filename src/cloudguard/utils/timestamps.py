from datetime import UTC, datetime


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse an AWS ISO 8601 timestamp (credential report style)."""
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed
