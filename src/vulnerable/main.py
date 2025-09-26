"""
Main entry point for the vulnerable API version
"""
import os
from src.shared.app_factory import ApplicationFactory

# Set environment to use vulnerable version
os.environ.setdefault("API_VERSION", "vulnerable")

# Create the vulnerable application
app_factory = ApplicationFactory()
app = app_factory.create_vulnerable_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "src.vulnerable.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )