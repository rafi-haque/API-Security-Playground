"""
Main entry point for the secure API version
"""
import os
from src.shared.app_factory import create_secure_app

# Set environment to use secure version
os.environ.setdefault("API_VERSION", "secure")

# Create the secure application
app = create_secure_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "src.secure.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )