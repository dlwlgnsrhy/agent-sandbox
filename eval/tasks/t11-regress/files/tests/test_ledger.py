import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from money import fmt
from ledger import parse, add_line
for n in (0, 5, 1234, -1234, -5000000):
    assert parse(fmt(n)) == n, (n, fmt(n), parse(fmt(n)))
assert parse(add_line(fmt(-1000), 300)) == -700
print("ok")
