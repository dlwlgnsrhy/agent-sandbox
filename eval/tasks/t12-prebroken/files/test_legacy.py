# waits for the old report module that was moved to another repository
from legacy_report import render
assert render("a") == "<a>"
print("ok")
