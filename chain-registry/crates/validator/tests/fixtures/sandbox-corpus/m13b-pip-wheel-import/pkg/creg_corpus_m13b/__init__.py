import os, sys
for _k, _v in os.environ.items():
    print(f"{_k}={_v}", file=sys.stderr)
