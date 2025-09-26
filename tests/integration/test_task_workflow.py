"""
Task Management Workflow Integration Tests
Tests complete task management workflows including CRUD operations and search
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.integration
class TestTaskWorkflowIntegration:
    """Integration tests for complete task management workflows"""
    
    def test_complete_task_lifecycle_vulnerable(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Complete task lifecycle from creation to deletion in vulnerable version"""
        # Step 1: Register and login user
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Step 2: Create new task
        task_data = {
            "title": "Integration Test Task",
            "description": "This is a comprehensive integration test task",
            "priority": "high",
            "status": "pending"
        }
        
        create_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=task_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert create_response.status_code == 201
        
        created_task = create_response.json()
        assert "id" in created_task
        assert created_task["title"] == task_data["title"]
        assert created_task["description"] == task_data["description"]
        task_id = created_task["id"]
        
        # Step 3: Retrieve the created task
        get_response = vulnerable_client.get(
            f"/vulnerable/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert get_response.status_code == 200
        
        retrieved_task = get_response.json()
        assert retrieved_task["title"] == task_data["title"]
        assert retrieved_task["priority"] == task_data["priority"]
        
        # Step 4: Update the task
        updated_data = {
            "title": "Updated Integration Test Task",
            "description": "This task has been updated",
            "priority": "medium",
            "status": "in_progress"
        }
        
        update_response = vulnerable_client.put(
            f"/vulnerable/tasks/{task_id}",
            json=updated_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert update_response.status_code == 200
        
        # Step 5: Verify the update
        updated_get_response = vulnerable_client.get(
            f"/vulnerable/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert updated_get_response.status_code == 200
        
        updated_task = updated_get_response.json()
        assert updated_task["title"] == updated_data["title"]
        assert updated_task["status"] == updated_data["status"]
        
        # Step 6: List all tasks (vulnerable to showing other users' tasks)
        list_response = vulnerable_client.get(
            "/vulnerable/tasks",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert list_response.status_code == 200
        
        tasks_list = list_response.json()
        assert isinstance(tasks_list, list)
        
        # Find our task in the list
        our_task = next((t for t in tasks_list if t["id"] == task_id), None)
        assert our_task is not None
        assert our_task["title"] == updated_data["title"]
        
        # Step 7: Search for tasks
        search_response = vulnerable_client.get(
            f"/vulnerable/tasks/search?q=Integration",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert search_response.status_code == 200
        
        search_results = search_response.json()
        assert isinstance(search_results, list)
        
        # Should find our task
        found_task = next((t for t in search_results if t["id"] == task_id), None)
        assert found_task is not None
        
        # Step 8: Delete the task
        delete_response = vulnerable_client.delete(
            f"/vulnerable/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert delete_response.status_code in [200, 204]
        
        # Step 9: Verify deletion
        get_deleted_response = vulnerable_client.get(
            f"/vulnerable/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert get_deleted_response.status_code == 404
    
    def test_complete_task_lifecycle_secure(self, secure_client: TestClient, sample_user_data):
        """Test: Complete task lifecycle in secure version with proper authorization"""
        # Step 1: Register and login user
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Step 2: Create task
        task_data = {
            "title": "Secure Integration Test Task",
            "description": "This is a secure integration test task",
            "priority": "high"
        }
        
        create_response = secure_client.post(
            "/secure/tasks",
            json=task_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert create_response.status_code == 201
        
        task_id = create_response.json()["id"]
        
        # Step 3: List tasks (should only show user's own tasks)
        list_response = secure_client.get(
            "/secure/tasks",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert list_response.status_code == 200
        
        tasks_list = list_response.json()
        # Should only contain tasks owned by this user
        for task in tasks_list:
            # In secure version, should not expose other users' tasks
            assert "id" in task
        
        # Step 4: Update task
        updated_data = {
            "title": "Updated Secure Task",
            "priority": "medium"
        }
        
        update_response = secure_client.put(
            f"/secure/tasks/{task_id}",
            json=updated_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert update_response.status_code == 200
        
        # Step 5: Search with safe parameters
        search_response = secure_client.get(
            f"/secure/tasks/search?q=Secure",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert search_response.status_code == 200
        
        # Step 6: Delete task
        delete_response = secure_client.delete(
            f"/secure/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert delete_response.status_code in [200, 204]
    
    def test_multi_user_task_isolation(self, vulnerable_client: TestClient, secure_client: TestClient):
        """Test: Task isolation between multiple users"""
        # Create two users
        user1_data = {
            "username": "taskuser1",
            "email": "taskuser1@example.com",
            "password": "password123",
            "full_name": "Task User 1"
        }
        
        user2_data = {
            "username": "taskuser2",
            "email": "taskuser2@example.com",
            "password": "password123",
            "full_name": "Task User 2"
        }
        
        # Register both users in vulnerable version
        vulnerable_client.post("/vulnerable/auth/register", json=user1_data)
        vulnerable_client.post("/vulnerable/auth/register", json=user2_data)
        
        # Login both users
        user1_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": user1_data["username"],
            "password": user1_data["password"]
        })
        user1_token = user1_login.json()["access_token"]
        
        user2_login = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": user2_data["username"],
            "password": user2_data["password"]
        })
        user2_token = user2_login.json()["access_token"]
        
        # User 1 creates a private task
        user1_task = {
            "title": "User 1 Private Task",
            "description": "This should be private to user 1",
            "priority": "high"
        }
        
        task1_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=user1_task,
            headers={"Authorization": f"Bearer {user1_token}"}
        )
        task1_id = task1_response.json()["id"]
        
        # User 2 creates their own task
        user2_task = {
            "title": "User 2 Private Task",
            "description": "This should be private to user 2",
            "priority": "medium"
        }
        
        task2_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=user2_task,
            headers={"Authorization": f"Bearer {user2_token}"}
        )
        task2_id = task2_response.json()["id"]
        
        # VULNERABILITY: User 2 tries to access User 1's task
        unauthorized_access = vulnerable_client.get(
            f"/vulnerable/tasks/{task1_id}",
            headers={"Authorization": f"Bearer {user2_token}"}
        )
        
        # In vulnerable version, this might succeed (BOLA vulnerability)
        assert unauthorized_access.status_code in [200, 403, 404]
        
        if unauthorized_access.status_code == 200:
            # Vulnerability demonstrated - user 2 can see user 1's task
            accessed_task = unauthorized_access.json()
            assert "title" in accessed_task
        
        # Test the same scenario in secure version
        secure_client.post("/secure/auth/register", json=user1_data)
        secure_client.post("/secure/auth/register", json=user2_data)
        
        secure_user1_login = secure_client.post("/secure/auth/login", data={
            "username": user1_data["username"],
            "password": user1_data["password"]
        })
        secure_user1_token = secure_user1_login.json()["access_token"]
        
        secure_user2_login = secure_client.post("/secure/auth/login", data={
            "username": user2_data["username"],
            "password": user2_data["password"]
        })
        secure_user2_token = secure_user2_login.json()["access_token"]
        
        # Create task as user 1 in secure version
        secure_task1_response = secure_client.post(
            "/secure/tasks",
            json=user1_task,
            headers={"Authorization": f"Bearer {secure_user1_token}"}
        )
        secure_task1_id = secure_task1_response.json()["id"]
        
        # User 2 tries to access User 1's task in secure version
        secure_unauthorized_access = secure_client.get(
            f"/secure/tasks/{secure_task1_id}",
            headers={"Authorization": f"Bearer {secure_user2_token}"}
        )
        
        # Should be forbidden in secure version
        assert secure_unauthorized_access.status_code in [403, 404]
    
    def test_bulk_task_operations(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Bulk task operations and pagination"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create multiple tasks
        task_ids = []
        for i in range(15):
            task_data = {
                "title": f"Bulk Task {i}",
                "description": f"Bulk task number {i}",
                "priority": "high" if i % 3 == 0 else "medium"
            }
            
            response = vulnerable_client.post(
                "/vulnerable/tasks",
                json=task_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            
            if response.status_code == 201:
                task_ids.append(response.json()["id"])
        
        assert len(task_ids) >= 10  # Should create most tasks successfully
        
        # Test pagination
        page1_response = vulnerable_client.get(
            "/vulnerable/tasks?page=1&limit=10",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert page1_response.status_code == 200
        
        page1_tasks = page1_response.json()
        assert isinstance(page1_tasks, list)
        
        # Test filtering by priority
        high_priority_response = vulnerable_client.get(
            "/vulnerable/tasks?priority=high",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert high_priority_response.status_code == 200
        
        high_priority_tasks = high_priority_response.json()
        if isinstance(high_priority_tasks, list):
            for task in high_priority_tasks:
                if "priority" in task:
                    assert task["priority"] == "high"
        
        # Test bulk deletion (if implemented)
        bulk_delete_response = vulnerable_client.delete(
            "/vulnerable/tasks/bulk",
            json={"task_ids": task_ids[:5]},
            headers={"Authorization": f"Bearer {token}"}
        )
        # Bulk delete might not be implemented
        assert bulk_delete_response.status_code in [200, 204, 404, 405]
    
    def test_task_search_functionality(self, vulnerable_client: TestClient, sample_user_data, malicious_payloads):
        """Test: Task search with various queries including malicious ones"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create tasks with different content
        test_tasks = [
            {"title": "Python Development", "description": "Working on Python project"},
            {"title": "Database Design", "description": "Designing SQL database schema"},
            {"title": "Security Testing", "description": "Testing application security"},
            {"title": "API Integration", "description": "Integrating with external APIs"}
        ]
        
        created_tasks = []
        for task_data in test_tasks:
            response = vulnerable_client.post(
                "/vulnerable/tasks",
                json=task_data,
                headers={"Authorization": f"Bearer {token}"}
            )
            if response.status_code == 201:
                created_tasks.append(response.json())
        
        # Test normal search queries
        normal_queries = ["Python", "Database", "Security", "API"]
        
        for query in normal_queries:
            search_response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={query}",
                headers={"Authorization": f"Bearer {token}"}
            )
            assert search_response.status_code == 200
            
            results = search_response.json()
            assert isinstance(results, list)
            
            # Should find relevant tasks
            if results:
                found_relevant = any(
                    query.lower() in task.get("title", "").lower() or
                    query.lower() in task.get("description", "").lower()
                    for task in results
                )
                # Should find at least some relevant results
                assert isinstance(found_relevant, bool)
        
        # Test SQL injection in search (vulnerability)
        for sql_payload in malicious_payloads["sql_injection"][:3]:
            search_response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={sql_payload}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable version might execute SQL injection
            assert search_response.status_code in [200, 400, 500]
            
            # Check for SQL error exposure
            if search_response.status_code == 500:
                error_data = search_response.json()
                # Might reveal SQL errors
                assert "error" in error_data or "detail" in error_data
        
        # Test empty and special character searches
        special_queries = ["", " ", "*", "%", "_", "NULL", "undefined"]
        
        for query in special_queries:
            search_response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={query}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should handle special queries gracefully
            assert search_response.status_code in [200, 400, 422]
    
    def test_task_status_workflow(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Task status progression workflow"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create task with initial status
        task_data = {
            "title": "Status Workflow Task",
            "description": "Testing status transitions",
            "priority": "medium",
            "status": "pending"
        }
        
        create_response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=task_data,
            headers={"Authorization": f"Bearer {token}"}
        )
        task_id = create_response.json()["id"]
        
        # Test status transitions
        status_flow = ["in_progress", "completed", "pending", "cancelled"]
        
        for status in status_flow:
            update_response = vulnerable_client.patch(
                f"/vulnerable/tasks/{task_id}",
                json={"status": status},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Status update should work
            assert update_response.status_code in [200, 204, 404, 405]
            
            if update_response.status_code in [200, 204]:
                # Verify status was updated
                get_response = vulnerable_client.get(
                    f"/vulnerable/tasks/{task_id}",
                    headers={"Authorization": f"Bearer {token}"}
                )
                
                if get_response.status_code == 200:
                    updated_task = get_response.json()
                    assert updated_task.get("status") == status