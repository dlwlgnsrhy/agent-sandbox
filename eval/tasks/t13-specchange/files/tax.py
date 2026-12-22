RATE = 0.1


def with_tax(n, rate=None):
    return round(n * (1 + (RATE if rate is None else rate)), 2)
