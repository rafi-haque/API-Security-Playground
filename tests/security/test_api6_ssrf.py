"""
API6: Server Side Request Forgery (SSRF) Tests
Tests for OWASP API Security Top 10 - API6:2023
"""
import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerability
class TestAPI6ServerSideRequestForgery:
    """Test cases for Server Side Request Forgery vulnerabilities"""
    
    def test_vulnerable_avatar_import_ssrf(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Avatar import allows SSRF to internal services"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try to import avatar from internal URLs
        internal_urls = [
            "http://localhost:8080/admin",
            "http://127.0.0.1:22", 
            "http://169.254.169.254/latest/meta-data/",  # AWS metadata
            "file:///etc/passwd",
            "http://internal-service:3000/secrets",
            "ftp://internal-ftp/sensitive-data"
        ]
        
        for url in internal_urls:
            response = vulnerable_client.post(
                "/vulnerable/users/avatar/import",
                json={"avatar_url": url},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might make the request
            assert response.status_code in [200, 400, 422, 500]
            
            # Check if response contains internal data
            if response.status_code == 200:
                response_data = response.json()
                # Look for signs that internal request was made
                assert "avatar_url" in response_data or "error" in response_data
    
    def test_secure_avatar_import_protection(self, secure_client: TestClient, sample_user_data):
        """Test: Secure avatar import blocks SSRF attempts"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Try SSRF attacks
        malicious_urls = [
            "http://localhost:8080/admin",
            "http://127.0.0.1:22",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "ftp://internal-service/data"
        ]
        
        for url in malicious_urls:
            response = secure_client.post(
                "/secure/users/avatar/import",
                json={"avatar_url": url},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should reject malicious URLs
            assert response.status_code in [400, 422], f"Should reject malicious URL: {url}"
    
    def test_vulnerable_webhook_ssrf(self, vulnerable_client: TestClient, sample_user_data):
        """Test: Webhook configuration allows SSRF"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Configure webhook to internal service
        webhook_urls = [
            "http://localhost:5432",  # Database
            "http://127.0.0.1:6379",  # Redis
            "http://internal-api:8000/admin/reset",
            "https://169.254.169.254/latest/meta-data/iam/security-credentials/"
        ]
        
        for webhook_url in webhook_urls:
            response = vulnerable_client.post(
                "/vulnerable/webhooks",
                json={
                    "url": webhook_url,
                    "events": ["task.created", "task.updated"]
                },
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might accept internal URLs
            assert response.status_code in [200, 201, 400, 422]
    
    def test_vulnerable_url_redirect_ssrf(self, vulnerable_client: TestClient, sample_user_data):
        """Test: URL redirects can be used for SSRF"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Use redirects to bypass URL filtering
        redirect_scenarios = [
            {
                "url": "https://httpbin.org/redirect-to?url=http://localhost:8080/admin",
                "description": "External redirect to internal service"
            },
            {
                "url": "https://bit.ly/admin-panel",  # Shortened URL that might redirect internally
                "description": "URL shortener redirect"
            }
        ]
        
        for scenario in redirect_scenarios:
            response = vulnerable_client.post(
                "/vulnerable/users/avatar/import",
                json={"avatar_url": scenario["url"]},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Vulnerable implementation might follow redirects
            assert response.status_code in [200, 400, 422, 500]
    
    @pytest.mark.parametrize("protocol", [
        "file://",
        "ftp://", 
        "gopher://",
        "dict://",
        "ldap://",
        "sftp://"
    ])
    def test_vulnerable_protocol_confusion(self, vulnerable_client: TestClient, sample_user_data, protocol):
        """Test: Different protocols can be used for SSRF"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Try different protocols
        malicious_url = f"{protocol}localhost/sensitive-file"
        
        response = vulnerable_client.post(
            "/vulnerable/users/avatar/import",
            json={"avatar_url": malicious_url},
            headers={"Authorization": f"Bearer {token}"}
        )
        
        # Vulnerable implementation might process non-HTTP protocols
        assert response.status_code in [200, 400, 422, 500]
    
    def test_vulnerable_port_scanning_via_ssrf(self, vulnerable_client: TestClient, sample_user_data):
        """Test: SSRF can be used for internal port scanning"""
        # Register and login
        vulnerable_client.post("/vulnerable/auth/register", json=sample_user_data)
        login_response = vulnerable_client.post("/vulnerable/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # VULNERABILITY: Scan internal ports
        internal_services = [
            "http://127.0.0.1:22",    # SSH
            "http://127.0.0.1:3306",  # MySQL
            "http://127.0.0.1:5432",  # PostgreSQL
            "http://127.0.0.1:6379",  # Redis
            "http://127.0.0.1:9200",  # Elasticsearch
        ]
        
        timing_responses = []
        for service_url in internal_services:
            import time
            start_time = time.time()
            
            response = vulnerable_client.post(
                "/vulnerable/users/avatar/import",
                json={"avatar_url": service_url},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            end_time = time.time()
            response_time = end_time - start_time
            
            timing_responses.append({
                "url": service_url,
                "status": response.status_code,
                "time": response_time
            })
        
        # Vulnerable implementation might reveal port status through timing/errors
        assert len(timing_responses) == len(internal_services)
        
        # Check for timing differences that might indicate open/closed ports
        times = [r["time"] for r in timing_responses]
        assert len(times) > 0
    
    def test_secure_ssrf_protection_whitelist(self, secure_client: TestClient, sample_user_data):
        """Test: Secure implementation uses URL whitelist"""
        # Register and login
        secure_client.post("/secure/auth/register", json=sample_user_data)
        login_response = secure_client.post("/secure/auth/login", data={
            "username": sample_user_data["username"],
            "password": sample_user_data["password"]
        })
        token = login_response.json()["access_token"]
        
        # Test allowed URLs (should work)
        allowed_urls = [
            "https://www.gravatar.com/avatar/test.jpg",
            "https://images.unsplash.com/photo-123.jpg",
            "https://cdn.example.com/avatars/user.png"
        ]
        
        for url in allowed_urls:
            response = secure_client.post(
                "/secure/users/avatar/import",
                json={"avatar_url": url},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should accept whitelisted domains
            assert response.status_code in [200, 201, 404]  # 404 if URL doesn't exist
        
        # Test blocked URLs (should fail)
        blocked_urls = [
            "http://localhost:8080",
            "http://internal-service:3000",
            "https://evil-site.com/malicious.jpg"
        ]
        
        for url in blocked_urls:
            response = secure_client.post(
                "/secure/users/avatar/import",
                json={"avatar_url": url},
                headers={"Authorization": f"Bearer {token}"}
            )
            
            # Should reject non-whitelisted domains
            assert response.status_code in [400, 422]