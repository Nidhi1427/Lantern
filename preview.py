"""Read-only demo preview; no local API or scanning."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
ROOT = str(Path(__file__).resolve().parent)
class Preview(SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs): super().__init__(*args,directory=ROOT,**kwargs)
    def do_GET(self):
        if urlparse(self.path).path not in ('/','/index.html','/app.js','/style.css'):
            return self.send_error(404)
        return super().do_GET()
    def do_POST(self): self.send_error(405)
if __name__ == '__main__':
    print('Demo preview: http://127.0.0.1:8766',flush=True)
    ThreadingHTTPServer(('127.0.0.1',8766),Preview).serve_forever()
