from money import fmt


def parse(s):
    n = int("".join(c for c in s if c.isdigit()))
    return -n if s.startswith("(") else n


def add_line(line, n):
    """line is a formatted amount; returns the new formatted amount."""
    return fmt(parse(line) + n)
