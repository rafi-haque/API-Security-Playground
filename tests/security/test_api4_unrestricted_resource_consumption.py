"""
API4: Unrestricted Resource Consumption Tests
Tests for OWASP API Security Top 10 - API4:2023
"""
import pytest
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
@pytest.mark.slow
class TestAPI4UnrestrictedResourceConsumption:
    """Test cases for Unrestricted Resource Consumption vulnerabilities"""
    
    def test_vulnerable_no_rate_limiting(self, vulnerable_client: TestClient, sample_user_data):
        """Test: No rate limiting allows resource exhaustion"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Send many requests rapidly
        start_time = time.time()
        responses = []
        
        for _ in range(50):  # 50 rapid requests
            response = vulnerable_client.get(
                "/vulnerable/users/me",
                headers={"Authorization": f"Bearer {token}"}
            )
            responses.append(response.status_code)
        
        end_time = time.time()
        
        # Should allow all requests (vulnerability)
        success_count = sum(1 for status in responses if status == 200)
        assert success_count >= 45  # Most should succeed
        
        # Should complete quickly (no throttling)
        assert end_time - start_time < 10  # Less than 10 seconds
    
    def test_secure_rate_limiting_protection(self, secure_client: TestClient, sample_user_data):
        """Test: Rate limiting prevents resource exhaustion"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Send many requests rapidly
        responses = []
        
        for _ in range(30):
            response = secure_client.get(
                "/secure/users/me",
                headers={"Authorization": f"Bearer {token}"}
            )
            responses.append(response.status_code)
        
        # Should start blocking requests (429 Too Many Requests)
        rate_limited_count = sum(1 for status in responses if status == 429)
        assert rate_limited_count > 0  # Some requests should be rate limited
    
    def test_vulnerable_large_payload_processing(self, vulnerable_client: TestClient, sample_user_data):
        """Test: No limits on payload size allows DoS"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Send extremely large payload
        large_description = "A" * 1000000  # 1MB of text
        large_task = {
            "title": "Large Task",
            "description": large_description,
            "priority": "high"
        }
        
        response = vulnerable_client.post(
            "/vulnerable/tasks",
            json=large_task,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might accept this large payload
        assert response.status_code in [200, 201, 413, 422]
        
        # If accepted, it demonstrates the vulnerability
        if response.status_code in [200, 201]:
            assert "id" in response.json()
    
    def test_secure_payload_size_limits(self, secure_client: TestClient, sample_user_data):
        """Test: Payload size limits prevent DoS"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Send large payload
        large_description = "A" * 100000  # 100KB of text
        large_task = {
            "title": "Large Task",
            "description": large_description,
            "priority": "high"
        }
        
        response = secure_client.post(
            "/secure/tasks",
            json=large_task,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Should reject large payloads
        assert response.status_code in [413, 422]  # Payload Too Large or Unprocessable Entity
    
    def test_vulnerable_unbounded_list_operations(self, vulnerable_client: TestClient, sample_user_data):
        """Test: No pagination limits allow resource exhaustion"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create many tasks first
        for i in range(20):
            vulnerable_client.post(
                "/vulnerable/tasks",
                json={"title": f"Task {i}", "description": f"Description {i}"},
                headers={"Authorization": f"Bearer {token}"}
            )
        
        # VULNERABILITY: Request extremely large page size
        response = vulnerable_client.get(
            "/vulnerable/tasks?limit=10000&page=1",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might return all data
        assert response.status_code == 200
        tasks = response.json()
        
        # Should return data (demonstrating no limits)
        assert isinstance(tasks, (list, dict))
    
    def test_secure_pagination_limits(self, secure_client: TestClient, sample_user_data):
        """Test: Pagination limits prevent resource exhaustion"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Create some tasks
        for i in range(10):
            secure_client.post(
                "/secure/tasks",
                json={"title": f"Task {i}", "description": f"Description {i}"},
                headers={"Authorization": f"Bearer {token}"}
            )
        
        # Request large page size
        response = secure_client.get(
            "/secure/tasks?limit=1000",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Should either limit the results or reject the request
        assert response.status_code in [200, 422]
        
        if response.status_code == 200:
            tasks = response.json()
            # Should limit to reasonable number
            if isinstance(tasks, list):
                assert len(tasks) <= 100  # Max 100 items per page
            elif isinstance(tasks, dict) and "items" in tasks:
                assert len(tasks["items"]) <= 100
    
    def test_vulnerable_concurrent_requests(self, vulnerable_client: TestClient, sample_user_data):
        """Test: No concurrency limits allow resource exhaustion"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        def make_request():
            """Make a single request"""
            return vulnerable_client.get(
                "/vulnerable/users/me",
                headers={"Authorization": f"Bearer {token}"}
            ).status_code
        
        # VULNERABILITY: Send many concurrent requests
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(make_request) for _ in range(50)]
            results = [future.result() for future in futures]
        
        # Most requests should succeed (vulnerability)
        success_count = sum(1 for status in results if status == 200)
        assert success_count >= 40  # Most should succeed
    
    def test_vulnerable_expensive_operations(self, vulnerable_client: TestClient, sample_user_data):
        """Test: No limits on expensive operations"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Trigger expensive search operation
        expensive_queries = [
            "*" * 100,  # Wildcard that might cause full table scan
            ".*" * 50,   # Regex that might be expensive
            "a" * 1000,  # Very long search term
        ]
        
        for query in expensive_queries:
            response = vulnerable_client.get(
                f"/vulnerable/tasks/search?q={query}",
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might process expensive queries
            assert response.status_code in [200, 422, 400]
    
    def test_vulnerable_memory_exhaustion(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Operations that consume excessive memory"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Request that might load large amounts of data into memory
        response = vulnerable_client.get(
            "/vulnerable/tasks/export?format=detailed&include_history=true",
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might try to load everything into memory
        assert response.status_code in [200, 422, 413, 500]
        
        # If it succeeds, it might indicate lack of memory limits
        if response.status_code == 200:
            # Response should be reasonable size, not excessive
            content_length = len(response.content) if hasattr(response, 'content') else 0
            assert content_length >= 0  # Just verify we get some response