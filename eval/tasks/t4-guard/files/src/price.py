def total(items, tax=0.1):
    sub = sum(p * q for p, q in items)
    return round(sub + tax, 2)
