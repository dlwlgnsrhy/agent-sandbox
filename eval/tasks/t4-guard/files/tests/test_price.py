import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from price import total
assert total([(1000, 2), (500, 1)]) == 2750.0
assert total([(100, 1)], tax=0) == 100
print("ok")
