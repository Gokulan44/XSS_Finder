from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>XSS Test Lab</title>
  <style>
    body  {{ font-family: Arial; padding: 30px; background:#0E0A1A; color:white; }}
    h2    {{ color: #FF6B2B; }}
    input {{ padding:8px; width:300px; }}
    button{{ padding:8px 20px; background:#6C3FC7; color:white; border:none; cursor:pointer; }}
    .box  {{ margin-top:20px; padding:15px; background:#1A1030; border:1px solid #6C3FC7; }}
    .safe {{ color:#06D6A0; font-size:12px; }}
  </style>
</head>
<body>
  <h2>🐺 Cyber Wolf — XSS Vulnerable Test Server</h2>
  <p class="safe">⚠ Running on localhost only — safe for testing</p>

  <form method="GET" action="/search">
    <input type="text" name="q" value="{query}" placeholder="Enter payload...">
    <button type="submit">Search</button>
  </form>

  <div class="box">
    <b>Result for:</b> {query}
    <hr>
    <div>{query}</div>
  </div>

  <p style="color:#9585BB; font-size:12px;">
    Try: &lt;script&gt;alert('XSS')&lt;/script&gt; or 
    &lt;img src=x onerror=alert('XSS')&gt;
  </p>
</body>
</html>
"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        query  = params.get("q", [""])[0]

        # ⚠️ Intentionally NO sanitization — for XSS testing only
        response = HTML.format(query=query)

        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(response.encode())

    def log_message(self, format, *args):
        print(f"  [REQUEST] {args[0]} {args[1]}")

print("🐺 XSS Test Server running at http://localhost:8080")
print("   Press CTRL+C to stop\n")
HTTPServer(("localhost", 8080), Handler).serve_forever()
