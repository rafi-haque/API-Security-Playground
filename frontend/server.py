#!/usr/bin/env python3
"""
Simple HTTP server to serve the API Security Playground frontend.

This serves the frontend on port 3000 and handles CORS for the API calls.
"""

import http.server
import socketserver
import os
import sys
from pathlib import Path

class CORSHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    frontend_dir = Path(__file__).parent
    
    # Change to frontend directory
    os.chdir(frontend_dir)
    
    with socketserver.TCPServer(("", port), CORSHTTPRequestHandler) as httpd:
        print(f"🌐 Frontend server starting on http://localhost:{port}")
        print(f"📁 Serving files from: {frontend_dir}")
        print("📋 Make sure your API servers are running:")
        print("   - Secure API: http://localhost:8000")
        print("   - Vulnerable API: http://localhost:8001")
        print("\n🚀 Open http://localhost:3000 in your browser to start!")
        print("Press Ctrl+C to stop the server")
        
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n👋 Server stopped!")

if __name__ == "__main__":
    main()