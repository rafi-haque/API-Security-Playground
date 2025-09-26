#!/bin/bash

# API Security Playground - Quick Start Script
# Starts all services in one command with virtual environment

set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PATH="$PROJECT_ROOT/venv"

echo "🚀 Starting API Security Playground from: $PROJECT_ROOT"

# Function to cleanup on exit
cleanup() {
    echo ""
    echo "🛑 Shutting down all services..."
    jobs -p | xargs -r kill
    exit 0
}

# Set trap for cleanup
trap cleanup SIGINT SIGTERM

# Check if Python is available
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is required but not installed"
    exit 1
fi

# Check if required directories exist
if [ ! -d "$PROJECT_ROOT/src" ]; then
    echo "❌ src directory not found"
    exit 1
fi

if [ ! -d "$PROJECT_ROOT/frontend" ]; then
    echo "❌ frontend directory not found"
    exit 1
fi

# Check if virtual environment exists
if [ ! -d "$VENV_PATH" ]; then
    echo "❌ Virtual environment not found at ./venv"
    echo "Please run: python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
    exit 1
fi

if [ ! -f "$VENV_PATH/bin/python" ]; then
    echo "❌ Python executable not found in virtual environment"
    exit 1
fi

echo "✅ Using existing virtual environment"
echo ""

# Start services in background
echo "🔒 Starting Secure API on port 8000..."
cd "$PROJECT_ROOT"
PYTHONPATH="$PROJECT_ROOT" "$VENV_PATH/bin/python" -m src.secure.main &
SECURE_PID=$!

echo "🚨 Starting Vulnerable API on port 8001..."
PYTHONPATH="$PROJECT_ROOT" "$VENV_PATH/bin/python" -m src.vulnerable.main &
VULNERABLE_PID=$!

echo "📱 Starting Frontend on port 3000..."
cd "$PROJECT_ROOT/frontend"
python3 server.py 3000 &
FRONTEND_PID=$!

# Wait a moment for services to start
sleep 3

echo ""
echo "============================================================"
echo "🎯 API Security Playground is Running!"
echo "============================================================"
echo "📱 Frontend (Interactive UI):  http://localhost:3000"
echo "🔒 Secure API:                http://localhost:8000"
echo "🚨 Vulnerable API:            http://localhost:8001"
echo "============================================================"
echo "📖 API Documentation:"
echo "   Secure API Docs:           http://localhost:8000/docs"
echo "   Vulnerable API Docs:       http://localhost:8001/docs"
echo "============================================================"
echo "ℹ️  Press Ctrl+C to stop all services"
echo "============================================================"

# Wait for all background jobs
wait