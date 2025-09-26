"""
Contract Tests for Task Endpoints
Tests API contract compliance for both vulnerable and secure task endpoints
"""

import pytest
import asyncio
from httpx import AsyncClient
from typing import Dict, Any, List
from src.shared.app_factory import ApplicationFactory
from datetime import datetime, timedelta


class TestTaskEndpointsContract:
    """Contract tests for task endpoints"""
    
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
    async def vulnerable_auth_headers(self, vulnerable_client):
        """Get authentication headers for vulnerable API"""
        register_data = {
            "username": "task_user_vuln",
            "email": "task_vuln@test.com",
            "password": "TestPass123!",
            "full_name": "Task Test User Vulnerable"
        }
        
        await vulnerable_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "task_user_vuln",
            "password": "TestPass123!"
        }
        
        response = await vulnerable_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.fixture
    async def secure_auth_headers(self, secure_client):
        """Get authentication headers for secure API"""
        register_data = {
            "username": "task_user_secure",
            "email": "task_secure@test.com",
            "password": "SecurePass123!",
            "full_name": "Task Test User Secure"
        }
        
        await secure_client.post("/auth/register", json=register_data)
        
        login_data = {
            "username": "task_user_secure",
            "password": "SecurePass123!"
        }
        
        response = await secure_client.post("/auth/login", json=login_data)
        token = response.json()["access_token"]
        
        return {"Authorization": f"Bearer {token}"}
    
    @pytest.fixture
    async def sample_task_data(self):
        """Sample task data for testing"""
        return {
            "title": "Contract Test Task",
            "description": "This is a test task for contract validation",
            "priority": "medium",
            "status": "pending",
            "due_date": (datetime.utcnow() + timedelta(days=7)).isoformat(),
            "tags": ["test", "contract"]
        }
    
    @pytest.mark.asyncio
    async def test_create_task_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers, sample_task_data):
        """Test POST /tasks contract for vulnerable API"""
        response = await vulnerable_client.post("/tasks", json=sample_task_data, headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 201
        data = response.json()
        
        # Required fields in response
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Field types and values
        assert isinstance(data["id"], (str, int))
        assert isinstance(data["title"], str)
        assert isinstance(data["description"], str)
        assert isinstance(data["priority"], str)
        assert isinstance(data["status"], str)
        assert isinstance(data["owner_id"], (str, int))
        assert isinstance(data["created_at"], str)
        assert isinstance(data["updated_at"], str)
        
        # Verify input data was preserved
        assert data["title"] == sample_task_data["title"]
        assert data["description"] == sample_task_data["description"]
        assert data["priority"] == sample_task_data["priority"]
        assert data["status"] == sample_task_data["status"]
        
        return data["id"]  # Return task ID for other tests
    
    @pytest.mark.asyncio
    async def test_create_task_contract_secure(self, secure_client, secure_auth_headers, sample_task_data):
        """Test POST /tasks contract for secure API"""
        response = await secure_client.post("/tasks", json=sample_task_data, headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 201
        data = response.json()
        
        # Required fields in response (same as vulnerable)
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Field types - secure version uses UUIDs
        assert isinstance(data["id"], str)
        assert isinstance(data["title"], str)
        assert isinstance(data["description"], str)
        assert isinstance(data["priority"], str)
        assert isinstance(data["status"], str)
        assert isinstance(data["owner_id"], str)
        assert isinstance(data["created_at"], str)
        assert isinstance(data["updated_at"], str)
        
        # Verify input data was preserved
        assert data["title"] == sample_task_data["title"]
        assert data["description"] == sample_task_data["description"]
        assert data["priority"] == sample_task_data["priority"]
        assert data["status"] == sample_task_data["status"]
        
        return data["id"]
    
    @pytest.mark.asyncio
    async def test_list_tasks_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers):
        """Test GET /tasks contract for vulnerable API"""
        # Create a task first
        task_data = {
            "title": "List Test Task",
            "description": "Task for list testing",
            "priority": "low",
            "status": "pending"
        }
        
        await vulnerable_client.post("/tasks", json=task_data, headers=vulnerable_auth_headers)
        
        # Test list endpoint
        response = await vulnerable_client.get("/tasks", headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should return a list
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
    
    @pytest.mark.asyncio
    async def test_list_tasks_contract_secure(self, secure_client, secure_auth_headers):
        """Test GET /tasks contract for secure API"""
        # Create a task first
        task_data = {
            "title": "Secure List Test Task",
            "description": "Task for secure list testing",
            "priority": "high",
            "status": "pending"
        }
        
        await secure_client.post("/tasks", json=task_data, headers=secure_auth_headers)
        
        # Test list endpoint
        response = await secure_client.get("/tasks", headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Should return a list
        assert isinstance(data, list)
        
        if len(data) > 0:
            task = data[0]
            # Each task should have required fields (same as vulnerable)
            assert "id" in task
            assert "title" in task
            assert "description" in task
            assert "priority" in task
            assert "status" in task
            assert "owner_id" in task
            assert "created_at" in task
            assert "updated_at" in task
    
    @pytest.mark.asyncio
    async def test_get_task_by_id_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers, sample_task_data):
        """Test GET /tasks/{id} contract for vulnerable API"""
        # Create a task first
        create_response = await vulnerable_client.post("/tasks", json=sample_task_data, headers=vulnerable_auth_headers)
        task_id = create_response.json()["id"]
        
        # Test get by ID
        response = await vulnerable_client.get(f"/tasks/{task_id}", headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should have same structure as create response
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Should match the created task
        assert data["id"] == task_id
        assert data["title"] == sample_task_data["title"]
    
    @pytest.mark.asyncio
    async def test_get_task_by_id_contract_secure(self, secure_client, secure_auth_headers, sample_task_data):
        """Test GET /tasks/{id} contract for secure API"""
        # Create a task first
        create_response = await secure_client.post("/tasks", json=sample_task_data, headers=secure_auth_headers)
        task_id = create_response.json()["id"]
        
        # Test get by ID
        response = await secure_client.get(f"/tasks/{task_id}", headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Should have same structure as vulnerable version
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Should match the created task
        assert data["id"] == task_id
        assert data["title"] == sample_task_data["title"]
    
    @pytest.mark.asyncio
    async def test_update_task_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers, sample_task_data):
        """Test PUT /tasks/{id} contract for vulnerable API"""
        # Create a task first
        create_response = await vulnerable_client.post("/tasks", json=sample_task_data, headers=vulnerable_auth_headers)
        task_id = create_response.json()["id"]
        
        # Update data
        update_data = {
            "title": "Updated Contract Task",
            "status": "in_progress",
            "priority": "high"
        }
        
        response = await vulnerable_client.put(f"/tasks/{task_id}", json=update_data, headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should return updated task with same structure
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Verify updates were applied
        assert data["title"] == "Updated Contract Task"
        assert data["status"] == "in_progress"
        assert data["priority"] == "high"
        assert data["id"] == task_id
    
    @pytest.mark.asyncio
    async def test_update_task_contract_secure(self, secure_client, secure_auth_headers, sample_task_data):
        """Test PUT /tasks/{id} contract for secure API"""
        # Create a task first
        create_response = await secure_client.post("/tasks", json=sample_task_data, headers=secure_auth_headers)
        task_id = create_response.json()["id"]
        
        # Update data
        update_data = {
            "title": "Updated Secure Contract Task",
            "status": "completed",
            "priority": "low"
        }
        
        response = await secure_client.put(f"/tasks/{task_id}", json=update_data, headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Should return updated task with same structure
        assert "id" in data
        assert "title" in data
        assert "description" in data
        assert "priority" in data
        assert "status" in data
        assert "owner_id" in data
        assert "created_at" in data
        assert "updated_at" in data
        
        # Verify updates were applied
        assert data["title"] == "Updated Secure Contract Task"
        assert data["status"] == "completed"
        assert data["priority"] == "low"
        assert data["id"] == task_id
    
    @pytest.mark.asyncio
    async def test_delete_task_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers, sample_task_data):
        """Test DELETE /tasks/{id} contract for vulnerable API"""
        # Create a task first
        create_response = await vulnerable_client.post("/tasks", json=sample_task_data, headers=vulnerable_auth_headers)
        task_id = create_response.json()["id"]
        
        response = await vulnerable_client.delete(f"/tasks/{task_id}", headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code in [200, 204]
        
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert isinstance(data["message"], str)
        
        # Verify task was deleted - should return 404
        get_response = await vulnerable_client.get(f"/tasks/{task_id}", headers=vulnerable_auth_headers)
        assert get_response.status_code == 404
    
    @pytest.mark.asyncio
    async def test_delete_task_contract_secure(self, secure_client, secure_auth_headers, sample_task_data):
        """Test DELETE /tasks/{id} contract for secure API"""
        # Create a task first
        create_response = await secure_client.post("/tasks", json=sample_task_data, headers=secure_auth_headers)
        task_id = create_response.json()["id"]
        
        response = await secure_client.delete(f"/tasks/{task_id}", headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code in [200, 204]
        
        if response.status_code == 200:
            data = response.json()
            assert "message" in data
            assert isinstance(data["message"], str)
        
        # Verify task was deleted - should return 404
        get_response = await secure_client.get(f"/tasks/{task_id}", headers=secure_auth_headers)
        assert get_response.status_code == 404
    
    @pytest.mark.asyncio
    async def test_search_tasks_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers):
        """Test POST /tasks/search contract for vulnerable API"""
        # Create some tasks for searching
        await vulnerable_client.post("/tasks", json={
            "title": "Searchable Task One",
            "description": "This task is searchable",
            "priority": "medium"
        }, headers=vulnerable_auth_headers)
        
        await vulnerable_client.post("/tasks", json={
            "title": "Another Task",
            "description": "This one has different content",
            "priority": "high"
        }, headers=vulnerable_auth_headers)
        
        # Test search
        search_data = {
            "query": "searchable",
            "search_fields": ["title", "description"]
        }
        
        response = await vulnerable_client.post("/tasks/search", json=search_data, headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should return a list of tasks
        assert isinstance(data, list)
        
        # Each result should have task structure
        for task in data:
            assert "id" in task
            assert "title" in task
            assert "description" in task
            assert "priority" in task
            assert "status" in task
            assert "owner_id" in task
            assert "created_at" in task
            assert "updated_at" in task
    
    @pytest.mark.asyncio
    async def test_search_tasks_contract_secure(self, secure_client, secure_auth_headers):
        """Test POST /tasks/search contract for secure API"""
        # Create some tasks for searching
        await secure_client.post("/tasks", json={
            "title": "Secure Searchable Task",
            "description": "This secure task is searchable",
            "priority": "medium"
        }, headers=secure_auth_headers)
        
        await secure_client.post("/tasks", json={
            "title": "Secure Another Task",
            "description": "This secure one has different content",
            "priority": "high"
        }, headers=secure_auth_headers)
        
        # Test search
        search_data = {
            "query": "searchable",
            "search_fields": ["title", "description"]
        }
        
        response = await secure_client.post("/tasks/search", json=search_data, headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Should return a list of tasks
        assert isinstance(data, list)
        
        # Each result should have same task structure as vulnerable version
        for task in data:
            assert "id" in task
            assert "title" in task
            assert "description" in task
            assert "priority" in task
            assert "status" in task
            assert "owner_id" in task
            assert "created_at" in task
            assert "updated_at" in task
    
    @pytest.mark.asyncio
    async def test_task_statistics_contract_vulnerable(self, vulnerable_client, vulnerable_auth_headers):
        """Test GET /tasks/stats/summary contract for vulnerable API"""
        # Create some tasks for statistics
        await vulnerable_client.post("/tasks", json={
            "title": "Stats Task 1",
            "description": "For stats testing",
            "priority": "high",
            "status": "pending"
        }, headers=vulnerable_auth_headers)
        
        await vulnerable_client.post("/tasks", json={
            "title": "Stats Task 2",
            "description": "For stats testing",
            "priority": "medium",
            "status": "completed"
        }, headers=vulnerable_auth_headers)
        
        response = await vulnerable_client.get("/tasks/stats/summary", headers=vulnerable_auth_headers)
        
        # Contract assertions
        assert response.status_code == 200
        data = response.json()
        
        # Should have statistics fields
        assert "total_tasks" in data
        assert "pending" in data
        assert "in_progress" in data
        assert "completed" in data
        assert "high_priority" in data
        
        # Field types
        assert isinstance(data["total_tasks"], int)
        assert isinstance(data["pending"], int)
        assert isinstance(data["in_progress"], int)
        assert isinstance(data["completed"], int)
        assert isinstance(data["high_priority"], int)
    
    @pytest.mark.asyncio
    async def test_task_statistics_contract_secure(self, secure_client, secure_auth_headers):
        """Test GET /tasks/stats/summary contract for secure API"""
        # Create some tasks for statistics
        await secure_client.post("/tasks", json={
            "title": "Secure Stats Task 1",
            "description": "For secure stats testing",
            "priority": "high",
            "status": "pending"
        }, headers=secure_auth_headers)
        
        await secure_client.post("/tasks", json={
            "title": "Secure Stats Task 2",
            "description": "For secure stats testing",
            "priority": "medium",
            "status": "completed"
        }, headers=secure_auth_headers)
        
        response = await secure_client.get("/tasks/stats/summary", headers=secure_auth_headers)
        
        # Contract assertions - should match vulnerable API structure
        assert response.status_code == 200
        data = response.json()
        
        # Should have same statistics fields as vulnerable version
        assert "total_tasks" in data
        assert "pending" in data
        assert "in_progress" in data
        assert "completed" in data
        assert "high_priority" in data
        
        # Field types
        assert isinstance(data["total_tasks"], int)
        assert isinstance(data["pending"], int)
        assert isinstance(data["in_progress"], int)
        assert isinstance(data["completed"], int)
        assert isinstance(data["high_priority"], int)
    
    @pytest.mark.asyncio
    async def test_authentication_required_contracts(self, vulnerable_client, secure_client):
        """Test that all task endpoints require authentication"""
        endpoints_to_test = [
            ("/tasks", "GET"),
            ("/tasks", "POST"),
            ("/tasks/1", "GET"),
            ("/tasks/1", "PUT"),
            ("/tasks/1", "DELETE"),
            ("/tasks/search", "POST"),
            ("/tasks/stats/summary", "GET")
        ]
        
        for endpoint, method in endpoints_to_test:
            # Test vulnerable API
            if method == "GET":
                response = await vulnerable_client.get(endpoint)
            elif method == "POST":
                response = await vulnerable_client.post(endpoint, json={})
            elif method == "PUT":
                response = await vulnerable_client.put(endpoint, json={})
            elif method == "DELETE":
                response = await vulnerable_client.delete(endpoint)
            
            # Should require authentication
            assert response.status_code == 401
            data = response.json()
            assert "detail" in data
            
            # Test secure API
            if method == "GET":
                response = await secure_client.get(endpoint)
            elif method == "POST":
                response = await secure_client.post(endpoint, json={})
            elif method == "PUT":
                response = await secure_client.put(endpoint, json={})
            elif method == "DELETE":
                response = await secure_client.delete(endpoint)
            
            # Should also require authentication
            assert response.status_code == 401
            data = response.json()
            assert "detail" in data
    
    @pytest.mark.asyncio
    async def test_validation_error_structure_contract(self, vulnerable_client, secure_client, vulnerable_auth_headers, secure_auth_headers):
        """Test that validation errors follow consistent structure"""
        invalid_task_data = {
            "title": "",  # Empty title should be invalid
            "priority": "invalid_priority",  # Invalid priority
            "status": "invalid_status"  # Invalid status
        }
        
        # Test vulnerable API
        response = await vulnerable_client.post("/tasks", json=invalid_task_data, headers=vulnerable_auth_headers)
        if response.status_code != 201:  # If validation exists
            data = response.json()
            assert "detail" in data or "message" in data
        
        # Test secure API - should have better validation
        response = await secure_client.post("/tasks", json=invalid_task_data, headers=secure_auth_headers)
        if response.status_code != 201:  # Should have validation
            data = response.json()
            assert "detail" in data or "message" in data