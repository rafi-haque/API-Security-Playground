"""
Placeholder Admin API - Temporarily disabled due to syntax issues
"""
from fastapi import APIRouter

# Create empty router as placeholder
router = APIRouter(tags=["admin"])

@router.get("/health")
async def admin_health_check():
    return {"status": "disabled", "message": "Admin API temporarily disabled"}