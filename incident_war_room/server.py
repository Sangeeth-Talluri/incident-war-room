from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .connectors import PARSERS, default_mock_connectors
from .graph import KnowledgeGraph
from .pipeline import run_pipeline

def make_handler(graph: KnowledgeGraph | None, audit_path: str):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            self._send(200, {"ok": True, "service": "incident-war-room",
                             "endpoints": ["/health", "/webhook/pagerduty", "/webhook/generic",
                                           "/webhook/slack", "/webhook/teams"]})
        def do_POST(self):
            source = self.path.rstrip("/").rsplit("/", 1)[-1]
            parser = PARSERS.get(source)
            if parser is None:
                return self._send(404, {"error": f"unknown source {source}"})
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
            result = run_pipeline(parser(payload), graph=graph,
                                  connectors=default_mock_connectors(), audit_path=audit_path)
            self._send(200, result)
        def log_message(self, *args):  # quiet
            pass
    return Handler

def serve(port: int = 8080, graph_path: str | None = None, audit_path: str = "audit.jsonl"):
    graph = KnowledgeGraph.from_dict(json.loads(Path(graph_path).read_text())) if graph_path else None
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(graph, audit_path))
    print(f"incident-war-room listening on :{port}  POST /webhook/pagerduty")
    server.serve_forever()
