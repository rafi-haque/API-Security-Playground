"""
Placeholder Tasks API - Temporarily disabled due to syntax issues
"""
from fastapi import APIRouter

# Create empty router as placeholder
router = APIRouter(tags=["tasks"])

@router.get("/health")
async def tasks_health_check():
    return {"status": "disabled", "message": "Tasks API temporarily disabled"}