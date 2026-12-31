"""Offline stand-in for the L1 RPC and the chain-spec server. No real network."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
seen = set()
def answer(call):
    m = call.get("method"); r = None
    if m == "eth_chainId": r = "0xaa36a7"
    elif m == "net_version": r = "11155111"
    elif m == "eth_blockNumber": r = "0x100"
    elif m == "eth_getCode": r = "0x6001"
    elif m == "eth_getLogs": r = []
    elif m == "eth_call": r = "0x" + format(10**21, "064x")  # every address holds 1000 tokens of stake
    elif m in ("eth_getBalance", "eth_gasPrice", "eth_getTransactionCount"): r = "0x1"
    if m not in seen: seen.add(m); print("rpc", m, "->", str(r)[:40], flush=True)
    return {"jsonrpc": "2.0", "id": call.get("id"), "result": r}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, kind="application/json"):
        self.send_response(code); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path in ("/chain-spec.json", "/chain-spec.json.sig"): self.send(200, open("/t" + self.path, "rb").read())
        else: self.send(404, b"{}")
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        out = [answer(c) for c in body] if isinstance(body, list) else answer(body)
        self.send(200, json.dumps(out).encode())
ThreadingHTTPServer(("0.0.0.0", 18545), H).serve_forever()
