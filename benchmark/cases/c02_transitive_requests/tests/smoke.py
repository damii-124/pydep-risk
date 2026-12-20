import sys
sys.path.insert(0, ".")
import app
assert app.status_ok(200) and not app.status_ok(404)
print("smoke ok")
