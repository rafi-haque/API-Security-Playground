"""
Main entry point for the secure API version
"""
import os
from src.shared.app_factory import ApplicationFactory

# Set environment to use secure version
os.environ.setdefault("API_VERSION", "secure")

# Create the secure application
app_factory = ApplicationFactory()
app = app_factory.create_secure_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "src.secure.main:app",
        host="0.0.0.0",
        port=8001,
        reload=True
    )