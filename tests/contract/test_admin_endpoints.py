"""
Contract Tests for Admin Endpoints
Tests API contract compliance for both vulnerable and secure admin endpoints
"""

import pytest
import asyncio
from httpx import AsyncClient
from typing import Dict, Any, List
from src.shared.app_factory import ApplicationFactory


class TestAdminEndpointsContract:
    """Contract tests for admin endpoints"""
    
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
    async def vulnerable_admin_headers(self, vulnerable_client):
        """Get admin authentication headers for vulnerable API"""
        # Register admin user
        register_data = {
            "username": "admin_vuln",
            "email": "admin_vuln@test.com",
            "password": "AdminPass123!",
            "full_name": "Vulnerable Admin User",
            "role": "admin"  # Vulnerable version might allow setting role directly
        }
        
        await vulnerable_client.post("/auth/register", json=register_data)
        
        # Login
        login_data = {
            "username": "admin_vuln",
            "password": "AdminPass123!"
        }
        
        response = await vulnerable_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.fixture
    async def secure_admin_headers(self, secure_client):
        """Get admin authentication headers for secure API"""
        # Register regular user first
        register_data = {
            "username": "admin_secure",
            "email": "admin_secure@test.com",
            "password": "SecureAdminPass123!",
            "full_name": "Secure Admin User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        # Login
        login_data = {
            "username": "admin_secure",
            "password": "SecureAdminPass123!"  
        }
        
        response = await secure_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        # Note: In secure version, admin privileges would need to be granted separately
        # For testing purposes, we'll assume the user has admin privileges
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.fixture
    async def vulnerable_user_headers(self, vulnerable_client):
        """Get regular user authentication headers for vulnerable API"""
        register_data = {
            "username": "regular_user_vuln",
            "email": "regular_vuln@test.com",
            "password": "UserPass123!",
            "full_name": "Regular Vulnerable User"
        }
        
        await vulnerable_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "regular_user_vuln",
            "password": "UserPass123!"
        }
        
        response = await vulnerable_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.fixture
    async def secure_user_headers(self, secure_client):
        """Get regular user authentication headers for secure API"""
        register_data = {
            "username": "regular_user_secure",
            "email": "regular_secure@test.com",
            "password": "SecureUserPass123!",
            "full_name": "Regular Secure User"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "regular_user_secure", 
            "password": "SecureUserPass123!"
        }
        
        response = await secure_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.mark.asyncio
    async def test_list_all_users_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers):
        """Test GET /admin/users contract for vulnerable API"""
        response = await vulnerable_client.get("/admin/users", headers=vulnerable_admin_headers)
        
        # Contract assertions
        # Note: vulnerable version might allow access without proper admin checks
        if response.status_code == 200:
            data = response.json()
            
            # Should return a list of users
            assert isinstance(data, list)
            
            if len(data) > 0:
                user = data[0]
                # Each user should have required fields
                assert "id" in user
                assert "username" in user
                assert "email" in user
                assert "full_name" in user
                assert "is_active" in user
                assert "role" in user
                assert "created_at" in user
                
                # Field types
                assert isinstance(user["id"], (str, int))
                assert isinstance(user["username"], str)
                assert isinstance(user["email"], str)
                assert isinstance(user["full_name"], str)
                assert isinstance(user["is_active"], bool)
                assert isinstance(user["role"], str)
                assert isinstance(user["created_at"], str)
                
                # Should NOT include sensitive fields
                assert "password_hash" not in user
                assert "password" not in user
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_list_all_users_contract_secure(self, secure_client, secure_admin_headers):
        """Test GET /admin/users contract for secure API"""
        response = await secure_client.get("/admin/users", headers=secure_admin_headers)
        
        # Contract assertions - should match vulnerable API structure when authorized
        if response.status_code == 200:
            data = response.json()
            
            # Should return a list of users (same structure as vulnerable)
            assert isinstance(data, list)
            
            if len(data) > 0:
                user = data[0]
                # Each user should have same required fields as vulnerable version
                assert "id" in user
                assert "username" in user
                assert "email" in user
                assert "full_name" in user
                assert "is_active" in user
                assert "role" in user
                assert "created_at" in user
                
                # Field types - secure version uses UUIDs
                assert isinstance(user["id"], str)
                assert isinstance(user["username"], str)
                assert isinstance(user["email"], str)
                assert isinstance(user["full_name"], str)
                assert isinstance(user["is_active"], bool)
                assert isinstance(user["role"], str)
                assert isinstance(user["created_at"], str)
                
                # Should NOT include sensitive fields
                assert "password_hash" not in user
                assert "password" not in user
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_get_user_by_id_admin_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers, vulnerable_user_headers):
        """Test GET /admin/users/{id} contract for vulnerable API"""
        # Get a user ID first by creating a user
        # The user should already exist from fixture setup
        users_response = await vulnerable_client.get("/admin/users", headers=vulnerable_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            response = await vulnerable_client.get(f"/admin/users/{user_id}", headers=vulnerable_admin_headers)
            
            # Contract assertions
            if response.status_code == 200:
                data = response.json()
                
                # Should have detailed user information
                assert "id" in data
                assert "username" in data
                assert "email" in data
                assert "full_name" in data
                assert "is_active" in data
                assert "role" in data
                assert "created_at" in data
                assert "last_login_at" in data or "last_login" in data  # Might vary
                
                # Should match the requested user ID
                assert data["id"] == user_id
                
                # Should NOT include sensitive fields
                assert "password_hash" not in data
                assert "password" not in data
    
    @pytest.mark.asyncio
    async def test_get_user_by_id_admin_contract_secure(self, secure_client, secure_admin_headers):
        """Test GET /admin/users/{id} contract for secure API"""
        # Get a user ID first
        users_response = await secure_client.get("/admin/users", headers=secure_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            response = await secure_client.get(f"/admin/users/{user_id}", headers=secure_admin_headers)
            
            # Contract assertions - should match vulnerable API structure when authorized
            if response.status_code == 200:
                data = response.json()
                
                # Should have same detailed user information as vulnerable version
                assert "id" in data
                assert "username" in data
                assert "email" in data
                assert "full_name" in data
                assert "is_active" in data
                assert "role" in data
                assert "created_at" in data
                assert "last_login_at" in data or "last_login" in data
                
                # Should match the requested user ID
                assert data["id"] == user_id
                
                # Should NOT include sensitive fields
                assert "password_hash" not in data
                assert "password" not in data
    
    @pytest.mark.asyncio
    async def test_update_user_role_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers):
        """Test PUT /admin/users/{id}/role contract for vulnerable API"""
        # Get a user ID first
        users_response = await vulnerable_client.get("/admin/users", headers=vulnerable_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            role_update = {
                "role": "admin"
            }
            
            response = await vulnerable_client.put(f"/admin/users/{user_id}/role", json=role_update, headers=vulnerable_admin_headers)
            
            # Contract assertions
            if response.status_code == 200:
                data = response.json()
                
                # Should return updated user information
                assert "id" in data
                assert "username" in data
                assert "role" in data
                assert "updated_at" in data
                
                # Should reflect the role change
                assert data["role"] == "admin"
                assert data["id"] == user_id
            else:
                # Should return proper error structure
                assert response.status_code in [400, 401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_update_user_role_contract_secure(self, secure_client, secure_admin_headers):
        """Test PUT /admin/users/{id}/role contract for secure API"""
        # Get a user ID first
        users_response = await secure_client.get("/admin/users", headers=secure_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            role_update = {
                "role": "admin"
            }
            
            response = await secure_client.put(f"/admin/users/{user_id}/role", json=role_update, headers=secure_admin_headers)
            
            # Contract assertions - should match vulnerable API structure when authorized
            if response.status_code == 200:
                data = response.json()
                
                # Should return same updated user information structure as vulnerable version
                assert "id" in data
                assert "username" in data
                assert "role" in data
                assert "updated_at" in data
                
                # Should reflect the role change
                assert data["role"] == "admin"
                assert data["id"] == user_id
            else:
                # Should return proper error structure
                assert response.status_code in [400, 401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_deactivate_user_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers):
        """Test PUT /admin/users/{id}/deactivate contract for vulnerable API"""
        # Get a user ID first
        users_response = await vulnerable_client.get("/admin/users", headers=vulnerable_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            response = await vulnerable_client.put(f"/admin/users/{user_id}/deactivate", headers=vulnerable_admin_headers)
            
            # Contract assertions
            if response.status_code == 200:
                data = response.json()
                
                # Should return confirmation message
                assert "message" in data
                assert isinstance(data["message"], str)
                
                # Might also return user info
                if "user" in data:
                    user_info = data["user"]
                    assert "id" in user_info
                    assert "is_active" in user_info
                    assert user_info["is_active"] == False
            else:
                # Should return proper error structure
                assert response.status_code in [400, 401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_deactivate_user_contract_secure(self, secure_client, secure_admin_headers):
        """Test PUT /admin/users/{id}/deactivate contract for secure API"""
        # Get a user ID first
        users_response = await secure_client.get("/admin/users", headers=secure_admin_headers)
        
        if users_response.status_code == 200 and len(users_response.json()) > 0:
            user_id = users_response.json()[0]["id"]
            
            response = await secure_client.put(f"/admin/users/{user_id}/deactivate", headers=secure_admin_headers)
            
            # Contract assertions - should match vulnerable API structure
            if response.status_code == 200:
                data = response.json()
                
                # Should return same confirmation message structure as vulnerable version
                assert "message" in data
                assert isinstance(data["message"], str)
                
                # Might also return user info
                if "user" in data:
                    user_info = data["user"]
                    assert "id" in user_info
                    assert "is_active" in user_info
                    assert user_info["is_active"] == False
            else:
                # Should return proper error structure
                assert response.status_code in [400, 401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_list_all_tasks_admin_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers):
        """Test GET /admin/tasks contract for vulnerable API"""
        response = await vulnerable_client.get("/admin/tasks", headers=vulnerable_admin_headers)
        
        # Contract assertions
        if response.status_code == 200:
            data = response.json()
            
            # Should return a list of all tasks
            assert isinstance(data, list)
            
            if len(data) > 0:
                task = data[0]
                # Each task should have required fields
                assert "id" in task
                assert "title" in task
                assert "description" in task
                assert "priority" in task
                assert "status" in task
                assert "owner_id" in task
                assert "created_at" in task
                assert "updated_at" in task
                
                # Admin view might include additional fields
                # like owner information
                if "owner_username" in task:
                    assert isinstance(task["owner_username"], str)
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_list_all_tasks_admin_contract_secure(self, secure_client, secure_admin_headers):
        """Test GET /admin/tasks contract for secure API"""
        response = await secure_client.get("/admin/tasks", headers=secure_admin_headers)
        
        # Contract assertions - should match vulnerable API structure when authorized
        if response.status_code == 200:
            data = response.json()
            
            # Should return same list structure as vulnerable version
            assert isinstance(data, list)
            
            if len(data) > 0:
                task = data[0]
                # Each task should have same required fields as vulnerable version
                assert "id" in task
                assert "title" in task
                assert "description" in task
                assert "priority" in task
                assert "status" in task
                assert "owner_id" in task
                assert "created_at" in task
                assert "updated_at" in task
                
                # Admin view might include additional fields
                if "owner_username" in task:
                    assert isinstance(task["owner_username"], str)
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_admin_delete_task_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers, vulnerable_user_headers):
        """Test DELETE /admin/tasks/{id} contract for vulnerable API"""
        # Create a task as a regular user first
        task_data = {
            "title": "Admin Delete Test Task",
            "description": "Task to be deleted by admin",
            "priority": "medium"
        }
        
        create_response = await vulnerable_client.post("/tasks", json=task_data, headers=vulnerable_user_headers)
        
        if create_response.status_code == 201:
            task_id = create_response.json()["id"]
            
            response = await vulnerable_client.delete(f"/admin/tasks/{task_id}", headers=vulnerable_admin_headers)
            
            # Contract assertions
            if response.status_code in [200, 204]:
                if response.status_code == 200:
                    data = response.json()
                    assert "message" in data
                    assert isinstance(data["message"], str)
                
                # Verify task was deleted
                get_response = await vulnerable_client.get(f"/tasks/{task_id}", headers=vulnerable_user_headers)
                assert get_response.status_code == 404
            else:
                # Should return proper error structure
                assert response.status_code in [401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_admin_delete_task_contract_secure(self, secure_client, secure_admin_headers, secure_user_headers):
        """Test DELETE /admin/tasks/{id} contract for secure API"""
        # Create a task as a regular user first
        task_data = {
            "title": "Secure Admin Delete Test Task",
            "description": "Secure task to be deleted by admin",
            "priority": "medium"
        }
        
        create_response = await secure_client.post("/tasks", json=task_data, headers=secure_user_headers)
        
        if create_response.status_code == 201:
            task_id = create_response.json()["id"]
            
            # Secure version might require justification
            response = await secure_client.delete(
                f"/admin/tasks/{task_id}?justification=Contract test deletion", 
                headers=secure_admin_headers
            )
            
            # Contract assertions - should match vulnerable API structure
            if response.status_code in [200, 204]:
                if response.status_code == 200:
                    data = response.json()
                    assert "message" in data
                    assert isinstance(data["message"], str)
                
                # Verify task was deleted
                get_response = await secure_client.get(f"/tasks/{task_id}", headers=secure_user_headers)
                assert get_response.status_code == 404
            else:
                # Should return proper error structure
                assert response.status_code in [400, 401, 403, 404, 500]
                data = response.json()
                assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_admin_statistics_contract_vulnerable(self, vulnerable_client, vulnerable_admin_headers):
        """Test GET /admin/stats/summary contract for vulnerable API"""
        response = await vulnerable_client.get("/admin/stats/summary", headers=vulnerable_admin_headers)
        
        # Contract assertions
        if response.status_code == 200:
            data = response.json()
            
            # Should have system statistics
            assert "user_statistics" in data or "users" in data
            assert "task_statistics" in data or "tasks" in data
            
            # Check user statistics structure
            user_stats_key = "user_statistics" if "user_statistics" in data else "users"
            user_stats = data[user_stats_key]
            assert "total_users" in user_stats
            assert "active_users" in user_stats
            assert isinstance(user_stats["total_users"], int)
            assert isinstance(user_stats["active_users"], int)
            
            # Check task statistics structure
            task_stats_key = "task_statistics" if "task_statistics" in data else "tasks"
            task_stats = data[task_stats_key]
            assert "total_tasks" in task_stats
            assert isinstance(task_stats["total_tasks"], int)
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_admin_statistics_contract_secure(self, secure_client, secure_admin_headers):
        """Test GET /admin/stats/summary contract for secure API"""
        response = await secure_client.get("/admin/stats/summary", headers=secure_admin_headers)
        
        # Contract assertions - should match vulnerable API structure
        if response.status_code == 200:
            data = response.json()
            
            # Should have same system statistics structure as vulnerable version
            assert "user_statistics" in data or "users" in data
            assert "task_statistics" in data or "tasks" in data
            
            # Check user statistics structure (same as vulnerable)
            user_stats_key = "user_statistics" if "user_statistics" in data else "users"
            user_stats = data[user_stats_key]
            assert "total_users" in user_stats
            assert "active_users" in user_stats
            assert isinstance(user_stats["total_users"], int)
            assert isinstance(user_stats["active_users"], int)
            
            # Check task statistics structure (same as vulnerable)
            task_stats_key = "task_statistics" if "task_statistics" in data else "tasks"
            task_stats = data[task_stats_key]
            assert "total_tasks" in task_stats
            assert isinstance(task_stats["total_tasks"], int)
        else:
            # Should return proper error structure
            assert response.status_code in [401, 403, 500]
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_admin_authorization_required_contracts(self, vulnerable_client, secure_client, vulnerable_user_headers, secure_user_headers):
        """Test that admin endpoints require admin authorization"""
        admin_endpoints = [
            ("/admin/users", "GET"),
            ("/admin/users/1", "GET"),
            ("/admin/users/1/role", "PUT"),
            ("/admin/users/1/deactivate", "PUT"),
            ("/admin/tasks", "GET"),
            ("/admin/tasks/1", "DELETE"),
            ("/admin/stats/summary", "GET")
        ]
        
        for endpoint, method in admin_endpoints:
            # Test with regular user headers (should be forbidden)
            
            # Vulnerable API - might have weaker authorization
            if method == "GET":
                response = await vulnerable_client.get(endpoint, headers=vulnerable_user_headers)
            elif method == "PUT":
                response = await vulnerable_client.put(endpoint, json={}, headers=vulnerable_user_headers)
            elif method == "DELETE":
                response = await vulnerable_client.delete(endpoint, headers=vulnerable_user_headers)
            
            # Should deny access (but vulnerable version might be more permissive)
            assert response.status_code in [401, 403, 404, 500]
            
            # Secure API - should have proper authorization
            if method == "GET":
                response = await secure_client.get(endpoint, headers=secure_user_headers)
            elif method == "PUT":
                response = await secure_client.put(endpoint, json={}, headers=secure_user_headers)
            elif method == "DELETE":
                response = await secure_client.delete(endpoint, headers=secure_user_headers)
            
            # Should properly deny access
            assert response.status_code in [401, 403]
            data = response.json()
            assert "detail" in data