from tax import with_tax
assert with_tax(100) == 110.0
assert with_tax(100, 0) == 100
print("ok")
