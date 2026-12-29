"""Pure parsers that turn catalog command output into structured data."""


class ParseError(ValueError):
    """Command output does not match the expected format."""
