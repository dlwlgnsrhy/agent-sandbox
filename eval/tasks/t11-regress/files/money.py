def fmt(n):
    s = "{:,}".format(abs(n))
    return "(%s)" % s if n < 0 else s
