"""
Contract Tests for User Endpoints
Tests API contract compliance for both vulnerable and secure user endpoints
"""

import pytest
import asyncio
from httpx import AsyncClient
from typing import Dict, Any
from src.shared.app_factory import ApplicationFactory
from tests.conftest import TestUser, get_test_user_token


class TestUserEndpointsContract:
    """Contract tests for user endpoints"""
    
    @pytest.fixture
    async def vulnerable_client(self):
        """Create vulnerable API client"""
        factory = ApplicationFactory()
        vulnerable_app = factory.create_vulnerable_app()
        async with AsyncClient(app=vulnerable_app, base_url="http://test") as client:
            yield client
    
    @pytest.fixture
    async def secure_client(self):
        """Create secure API client"""
        factory = ApplicationFactory()
        secure_app = factory.create_secure_app()
        async with AsyncClient(app=secure_app, base_url="http://test") as client:
            yield client
    
    @pytest.fixture
    async def auth_headers(self, vulnerable_client):
        """Get authentication headers for testing"""
        # Register and login a test user
        register_data = {
            "username": "contract_user",
            "email": "contract@test.com",
            "password": "TestPass123!",
            "full_name": "Contract Test User"
        }
        
        await vulnerable_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "contract_user",
            "password": "TestPass123!"
        }
        
        response = await vulnerable_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.mark.asyncio
    async def test_get_user_profile_contract_vulnerable(self, vulnerable_client, auth_headers):
        """Test GET /users/me contract for vulnerable API"""
        response = await vulnerable_client.get("/users/me", headers=auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Required fields in response
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "created_at" in data
        
        # Field types
        assert isinstance(data["id"], (str, int))
        assert isinstance(data["username"], str)
        assert isinstance(data["email"], str)
        assert isinstance(data["full_name"], str)
        assert isinstance(data["is_active"], bool)
        assert isinstance(data["role"], str)
        assert isinstance(data["created_at"], str)
        
        # Should NOT include sensitive fields like password_hash
        assert "password_hash" not in data
        assert "password" not in data
    
    @pytest.mark.asyncio
    async def test_get_user_profile_contract_secure(self, secure_client):
        """Test GET /users/me contract for secure API"""
        # Register and login for secure API
        register_data = {
            "username": "secure_contract_user",
            "email": "secure_contract@test.com", 
            "password": "SecurePass123!",
            "full_name": "Secure Contract Test User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "secure_contract_user",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        
        response = await secure_client.get("/users/me", headers=headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Same required fields as vulnerable version
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "created_at" in data
        
        # Field types
        assert isinstance(data["id"], str)  # Secure version uses UUIDs
        assert isinstance(data["username"], str)
        assert isinstance(data["email"], str)
        assert isinstance(data["full_name"], str)
        assert isinstance(data["is_active"], bool)
        assert isinstance(data["role"], str)
        assert isinstance(data["created_at"], str)
        
        # Should NOT include sensitive fields
        assert "password_hash" not in data
        assert "password" not in data
    
    @pytest.mark.asyncio
    async def test_update_user_profile_contract_vulnerable(self, vulnerable_client, auth_headers):
        """Test PUT /users/me contract for vulnerable API"""
        update_data = {
            "full_name": "Updated Contract User",
            "email": "updated_contract@test.com"
        }
        
        response = await vulnerable_client.put("/users/me", json=update_data, headers=auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should return updated user object with same structure
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "updated_at" in data
        
        # Verify updates were applied
        assert data["full_name"] == "Updated Contract User"
        assert data["email"] == "updated_contract@test.com"
    
    @pytest.mark.asyncio
    async def test_update_user_profile_contract_secure(self, secure_client):
        """Test PUT /users/me contract for secure API"""
        # Setup user for secure API
        register_data = {
            "username": "secure_update_user",
            "email": "secure_update@test.com",
            "password": "SecurePass123!",
            "full_name": "Secure Update User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "secure_update_user",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        
        update_data = {
            "full_name": "Updated Secure User",
            "email": "updated_secure@test.com"
        }
        
        response = await secure_client.put("/users/me", json=update_data, headers=headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Same response structure
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "updated_at" in data
        
        # Verify updates were applied
        assert data["full_name"] == "Updated Secure User"
        assert data["email"] == "updated_secure@test.com"
    
    @pytest.mark.asyncio
    async def test_get_user_by_id_contract_vulnerable(self, vulnerable_client, auth_headers):
        """Test GET /users/{id} contract for vulnerable API"""
        # First get current user to get ID
        profile_response = await vulnerable_client.get("/users/me", headers=auth_headers)
        user_id = profile_response.json()["id"]
        
        response = await vulnerable_client.get(f"/users/{user_id}", headers=auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should have same structure as profile endpoint
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "created_at" in data
        
        assert data["id"] == user_id
    
    @pytest.mark.asyncio
    async def test_get_user_by_id_contract_secure(self, secure_client):
        """Test GET /users/{id} contract for secure API"""
        # Setup user for secure API
        register_data = {
            "username": "secure_getuser",
            "email": "secure_getuser@test.com",
            "password": "SecurePass123!",
            "full_name": "Secure Get User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "secure_getuser",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        
        # Get user ID from profile
        profile_response = await secure_client.get("/users/me", headers=headers)
        user_id = profile_response.json()["id"]
        
        response = await secure_client.get(f"/users/{user_id}", headers=headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Same structure as vulnerable version
        assert "id" in data
        assert "username" in data
        assert "email" in data
        assert "full_name" in data
        assert "is_active" in data
        assert "role" in data
        assert "created_at" in data
        
        assert data["id"] == user_id
    
    @pytest.mark.asyncio
    async def test_upload_avatar_contract_vulnerable(self, vulnerable_client, auth_headers):
        """Test POST /users/me/avatar contract for vulnerable API"""
        # Create a fake image file
        files = {"file": ("test.jpg", b"fake-image-data", "image/jpeg")}
        
        response = await vulnerable_client.post("/users/me/avatar", files=files, headers=auth_headers)
        
        # Contract assertions
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert "avatar_url" in data
            assert isinstance(data["message"], str)
            assert isinstance(data["avatar_url"], str)
        else:
            # Should at least return proper error structure
            assert response.status_code in [400, 413, 422, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_upload_avatar_contract_secure(self, secure_client):
        """Test POST /users/me/avatar contract for secure API"""
        # Setup user for secure API
        register_data = {
            "username": "secure_avatar_user",
            "email": "secure_avatar@test.com",
            "password": "SecurePass123!",
            "full_name": "Secure Avatar User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "secure_avatar_user",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        
        # Create a fake image file
        files = {"file": ("test.jpg", b"fake-image-data", "image/jpeg")}
        
        response = await secure_client.post("/users/me/avatar", files=files, headers=headers)
        
        # Contract assertions - should match vulnerable API structure
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert "avatar_url" in data
            assert isinstance(data["message"], str)
            assert isinstance(data["avatar_url"], str)
        else:
            # Should at least return proper error structure
            assert response.status_code in [400, 413, 422, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_import_avatar_contract_vulnerable(self, vulnerable_client, auth_headers):
        """Test POST /users/me/import-avatar contract for vulnerable API"""
        import_data = {
            "url": "https://example.com/avatar.jpg"
        }
        
        response = await vulnerable_client.post("/users/me/import-avatar", json=import_data, headers=auth_headers)
        
        # Contract assertions
        # This endpoint might be vulnerable to SSRF, but should still have consistent structure
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert "avatar_url" in data
        else:
            assert response.status_code in [400, 422, 500, 503]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_import_avatar_contract_secure(self, secure_client):
        """Test POST /users/me/import-avatar contract for secure API"""
        # Setup user for secure API
        register_data = {
            "username": "secure_import_user",
            "email": "secure_import@test.com",
            "password": "SecurePass123!",
            "full_name": "Secure Import User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "secure_import_user",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        
        import_data = {
            "url": "https://example.com/avatar.jpg"
        }
        
        response = await secure_client.post("/users/me/import-avatar", json=import_data, headers=headers)
        
        # Contract assertions - should match vulnerable API structure
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert "avatar_url" in data
        else:
            # Should reject invalid URLs more strictly than vulnerable version
            assert response.status_code in [400, 422, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_authentication_required_contracts(self, vulnerable_client, secure_client):
        """Test that all user endpoints require authentication"""
        endpoints_to_test = [
            ("/users/me", "GET"),
            ("/users/me", "PUT"),
            ("/users/me/avatar", "POST"),
            ("/users/me/import-avatar", "POST"),
            ("/users/1", "GET")  # This will test BOLA but should still require auth
        ]
        
        for endpoint, method in endpoints_to_test:
            # Test vulnerable API
            if method == "GET":
                response = await vulnerable_client.get(endpoint)
            elif method == "PUT":
                response = await vulnerable_client.put(endpoint, json={})
            elif method == "POST":
                response = await vulnerable_client.post(endpoint, json={})
            
            # Should require authentication
            assert response.status_code == 401
            data = response.json()
            assert "detail" in data
            
            # Test secure API
            if method == "GET":
                response = await secure_client.get(endpoint)
            elif method == "PUT":
                response = await secure_client.put(endpoint, json={})
            elif method == "POST":
                response = await secure_client.post(endpoint, json={})
            
            # Should also require authentication
            assert response.status_code == 401
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_error_response_structure_contract(self, vulnerable_client, secure_client, auth_headers):
        """Test that error responses follow consistent structure"""
        # Test with invalid data
        invalid_update = {
            "email": "not-an-email"  # Invalid email format
        }
        
        # Vulnerable API
        response = await vulnerable_client.put("/users/me", json=invalid_update, headers=auth_headers)
        if response.status_code != 200:  # If validation exists
            data = response.json()
            assert "detail" in data or "message" in data
        
        # Setup for secure API
        register_data = {
            "username": "error_test_user",
            "email": "error_test@test.com",
            "password": "SecurePass123!",
            "full_name": "Error Test User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "error_test_user",
            "password": "SecurePass123!"
        }
        
        login_response = await secure_client.post("/auth/login", json=login_data)
        token = login_response.json()["access_token"]
        secure_headers = {"Authorization": f"Bearer {token}"}
        
        # Secure API
        response = await secure_client.put("/users/me", json=invalid_update, headers=secure_headers)
        if response.status_code != 200:  # Should have validation
            data = response.json()
            assert "detail" in data or "message" in data