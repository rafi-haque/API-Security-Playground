#!/usr/bin/env python3
"""
API Security Playground - Master Launcher Script
Starts all services: Secure API, Vulnerable API, and Frontend
"""

import os
import sys
import subprocess
import time
import signal
import threading
from pathlib import Path

class PlaygroundLauncher:
    def __init__(self):
        self.project_root = Path(__file__).parent
        self.processes = []
        self.running = True
        
    def log(self, message, level="INFO"):
        """Log messages with timestamp and level"""
        timestamp = time.strftime("%H:%M:%S")
        colors = {
            "INFO": "\033[92m",  # Green
            "ERROR": "\033[91m", # Red
            "WARN": "\033[93m",  # Yellow
            "RESET": "\033[0m"   # Reset
        }
        color = colors.get(level, colors["INFO"])
        print(f"{color}[{timestamp}] {level}: {message}{colors['RESET']}")
    
    def setup_venv(self):
        """Set up paths for existing virtual environment"""
        venv_path = self.project_root / "venv"
        
        if not venv_path.exists():
            self.log("Virtual environment not found at ./venv", "ERROR")
            self.log("Please run: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt", "ERROR")
            return False
        
        # Set up paths for virtual environment
        if sys.platform == "win32":
            self.venv_python = venv_path / "Scripts" / "python.exe"
            self.venv_pip = venv_path / "Scripts" / "pip.exe"
        else:
            self.venv_python = venv_path / "bin" / "python"
            self.venv_pip = venv_path / "bin" / "pip"
            
        # Check if virtual environment Python exists
        if not self.venv_python.exists():
            self.log(f"Python executable not found in venv: {self.venv_python}", "ERROR")
            return False
            
        self.log("Using existing virtual environment ✓")
        return True
    
    def check_dependencies(self):
        """Check if required dependencies are available"""
        self.log("Checking dependencies...")
        
        # Check Python
        if sys.version_info < (3, 11):
            self.log("Python 3.11+ required", "ERROR")
            return False
            
        # Check if src directory exists
        src_dir = self.project_root / "src"
        if not src_dir.exists():
            self.log("src directory not found", "ERROR")
            return False
            
        # Check if frontend directory exists
        frontend_dir = self.project_root / "frontend"
        if not frontend_dir.exists():
            self.log("frontend directory not found", "ERROR")
            return False
        
        # Set up virtual environment paths
        if not self.setup_venv():
            return False
            
        self.log("All dependencies OK ✓")
        return True
    
    def start_service(self, name, command, cwd, port, delay=2, env=None):
        """Start a service in a subprocess"""
        self.log(f"Starting {name} on port {port}...")
        
        try:
            process = subprocess.Popen(
                command,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                universal_newlines=True,
                env=env or os.environ
            )
            
            self.processes.append({
                'name': name,
                'process': process,
                'port': port
            })
            
            # Give service time to start
            time.sleep(delay)
            
            # Check if process is still running
            if process.poll() is None:
                self.log(f"{name} started successfully on port {port} ✓")
                return True
            else:
                stdout, stderr = process.communicate()
                self.log(f"Failed to start {name}: {stderr}", "ERROR")
                return False
                
        except Exception as e:
            self.log(f"Error starting {name}: {e}", "ERROR")
            return False
    
    def monitor_services(self):
        """Monitor running services and restart if needed"""
        while self.running:
            time.sleep(5)  # Check every 5 seconds
            
            for service in self.processes:
                if service['process'].poll() is not None:
                    self.log(f"{service['name']} stopped unexpectedly", "WARN")
                    # Could implement restart logic here if needed
            
    def signal_handler(self, signum, frame):
        """Handle Ctrl+C gracefully"""
        self.log("Shutting down API Security Playground...")
        self.running = False
        self.stop_all_services()
        sys.exit(0)
    
    def stop_all_services(self):
        """Stop all running services"""
        for service in self.processes:
            if service['process'].poll() is None:
                self.log(f"Stopping {service['name']}...")
                service['process'].terminate()
                
                # Wait for graceful shutdown
                try:
                    service['process'].wait(timeout=5)
                except subprocess.TimeoutExpired:
                    service['process'].kill()
                    
        self.processes.clear()
    
    def show_urls(self):
        """Display access URLs"""
        print("\n" + "="*60)
        print("🎯 API Security Playground is Running!")
        print("="*60)
        print("📱 Frontend (Interactive UI):  http://localhost:3000")
        print("🔒 Secure API:                http://localhost:8000")
        print("🚨 Vulnerable API:            http://localhost:8001")
        print("="*60)
        print("📖 API Documentation:")
        print("   Secure API Docs:           http://localhost:8000/docs")
        print("   Vulnerable API Docs:       http://localhost:8001/docs")
        print("="*60)
        print("ℹ️  Press Ctrl+C to stop all services")
        print("="*60)
    
    def run(self):
        """Main run method"""
        # Set up signal handler
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        self.log("🚀 Starting API Security Playground...")
        
        # Check dependencies
        if not self.check_dependencies():
            sys.exit(1)
        
        # Start services
        services_started = 0
        
        # Start Secure API
        secure_env = os.environ.copy()
        secure_env['PYTHONPATH'] = str(self.project_root)
        if self.start_service(
            name="Secure API",
            command=[str(self.venv_python), "-m", "src.secure.main"],
            cwd=self.project_root,
            port=8000,
            env=secure_env
        ):
            services_started += 1
        
        # Start Vulnerable API  
        vulnerable_env = os.environ.copy()
        vulnerable_env['PYTHONPATH'] = str(self.project_root)
        if self.start_service(
            name="Vulnerable API", 
            command=[str(self.venv_python), "-m", "src.vulnerable.main"],
            cwd=self.project_root,
            port=8001,
            env=vulnerable_env
        ):
            services_started += 1
        
        # Start Frontend (uses system Python as it has no dependencies)
        if self.start_service(
            name="Frontend Server",
            command=[sys.executable, "server.py", "3000"],
            cwd=self.project_root / "frontend",
            port=3000
        ):
            services_started += 1
        
        if services_started < 3:
            self.log("Some services failed to start", "ERROR")
            self.stop_all_services()
            sys.exit(1)
        
        # Show access information
        self.show_urls()
        
        # Start monitoring thread
        monitor_thread = threading.Thread(target=self.monitor_services)
        monitor_thread.daemon = True
        monitor_thread.start()
        
        # Keep main thread alive
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.signal_handler(signal.SIGINT, None)

def main():
    """Entry point"""
    launcher = PlaygroundLauncher()
    launcher.run()

if __name__ == "__main__":
    main()