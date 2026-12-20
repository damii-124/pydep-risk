import sys
sys.path.insert(0, ".")
import app
assert app.pool() is not None
print("smoke ok")
