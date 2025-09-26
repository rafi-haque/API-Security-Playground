// Configuration
const API_CONFIG = {
    secure: 'http://localhost:8000',
    vulnerable: 'http://localhost:8001'
};

// Global state
let currentUser = {
    vulnerable: null,
    secure: null,
    vulnerableToken: null,
    secureToken: null
};

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeNavigation();
    checkAPIStatus();
    initializeForms();
});

// Navigation handling
function initializeNavigation() {
    const navLinks = document.querySelectorAll('.nav-link');
    const sections = document.querySelectorAll('.vulnerability-section');
    
    navLinks.forEach(link => {
        link.addEventListener('click', function(e) {
            e.preventDefault();
            
            // Remove active class from all links and sections
            navLinks.forEach(l => l.classList.remove('active'));
            sections.forEach(s => s.classList.remove('active'));
            
            // Add active class to clicked link
            this.classList.add('active');
            
            // Show corresponding section
            const targetId = this.getAttribute('href').substring(1);
            const targetSection = document.getElementById(targetId);
            if (targetSection) {
                targetSection.classList.add('active');
                targetSection.classList.add('fade-in');
            }
        });
    });
}

// Check API status
async function checkAPIStatus() {
    const vulnerableStatus = document.getElementById('vulnerable-status');
    const secureStatus = document.getElementById('secure-status');
    
    try {
        const vulnerableResponse = await fetch(`${API_CONFIG.vulnerable}/health`);
        vulnerableStatus.textContent = vulnerableResponse.ok ? 'Online' : 'Offline';
        vulnerableStatus.className = `status-indicator ${vulnerableResponse.ok ? 'status-online' : 'status-offline'}`;
    } catch (error) {
        vulnerableStatus.textContent = 'Offline';
        vulnerableStatus.className = 'status-indicator status-offline';
    }
    
    try {
        const secureResponse = await fetch(`${API_CONFIG.secure}/health`);
        secureStatus.textContent = secureResponse.ok ? 'Online' : 'Offline';
        secureStatus.className = `status-indicator ${secureResponse.ok ? 'status-online' : 'status-offline'}`;
    } catch (error) {
        secureStatus.textContent = 'Offline';
        secureStatus.className = 'status-indicator status-offline';
    }
}

// Initialize all forms
function initializeForms() {
    initializeSQLInjectionForms();
    initializeBOLAForms();
    initializeMassAssignmentForms();
    initializeDataExposureForms();
    initializeAuthBypassForms();
    initializeRateLimitForms();
}

// SQL Injection Forms
function initializeSQLInjectionForms() {
    const sqlForm = document.getElementById('sql-injection-form');
    const sqlSecureForm = document.getElementById('sql-injection-secure-form');
    
    if (sqlForm) {
        sqlForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testSQLInjection('vulnerable');
        });
    }
    
    if (sqlSecureForm) {
        sqlSecureForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testSQLInjection('secure');
        });
    }
}

async function testSQLInjection(apiType) {
    const username = document.getElementById(`sql-username${apiType === 'secure' ? '-secure' : ''}`).value;
    const password = document.getElementById(`sql-password${apiType === 'secure' ? '-secure' : ''}`).value;
    const resultBox = document.getElementById(`sql-injection${apiType === 'secure' ? '-secure' : ''}-result`);
    
    showLoading(resultBox, 'Testing SQL injection...');
    
    try {
        const baseUrl = apiType === 'secure' ? API_CONFIG.secure : API_CONFIG.vulnerable;
        const endpoint = `${baseUrl}/${apiType}/auth/login`;
        
        const response = await fetch(endpoint, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            if (apiType === 'vulnerable') {
                showResult(resultBox, 'success', 
                    `🚨 SQL INJECTION SUCCESSFUL! 🚨\n\n` +
                    `Status: ${response.status}\n` +
                    `Response: ${JSON.stringify(data, null, 2)}\n\n` +
                    `This proves the vulnerable API is susceptible to SQL injection.\n` +
                    `The malicious payload bypassed authentication!`
                );
            } else {
                showResult(resultBox, 'warning', 
                    `Unexpected success on secure API:\n\n` +
                    `Status: ${response.status}\n` +
                    `Response: ${JSON.stringify(data, null, 2)}`
                );
            }
        } else {
            if (apiType === 'secure') {
                showResult(resultBox, 'success', 
                    `✅ SECURE API PROTECTED! ✅\n\n` +
                    `Status: ${response.status}\n` +
                    `Error: ${data.detail || JSON.stringify(data, null, 2)}\n\n` +
                    `The secure API properly rejected the SQL injection attempt.\n` +
                    `Parameterized queries prevented the attack!`
                );
            } else {
                showResult(resultBox, 'error', 
                    `Unexpected failure on vulnerable API:\n\n` +
                    `Status: ${response.status}\n` +
                    `Error: ${data.detail || JSON.stringify(data, null, 2)}`
                );
            }
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

// BOLA Forms
function initializeBOLAForms() {
    // User creation forms
    const createUser1Form = document.getElementById('create-user-1');
    const createUser2Form = document.getElementById('create-user-2');
    
    if (createUser1Form) {
        createUser1Form.addEventListener('submit', async function(e) {
            e.preventDefault();
            await createUser(this, 1);
        });
    }
    
    if (createUser2Form) {
        createUser2Form.addEventListener('submit', async function(e) {
            e.preventDefault();
            await createUser(this, 2);
        });
    }
    
    // BOLA login
    const bolaLoginBtn = document.getElementById('bola-login-btn');
    if (bolaLoginBtn) {
        bolaLoginBtn.addEventListener('click', async function() {
            await loginForBOLA();
        });
    }
    
    // BOLA exploit forms
    const bolaForm = document.getElementById('bola-exploit-form');
    const bolaSecureForm = document.getElementById('bola-secure-form');
    
    if (bolaForm) {
        bolaForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testBOLA('vulnerable');
        });
    }
    
    if (bolaSecureForm) {
        bolaSecureForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testBOLA('secure');
        });
    }
}

async function createUser(form, userNumber) {
    const formData = new FormData(form);
    const userData = Object.fromEntries(formData.entries());
    
    // Make username and email unique by adding timestamp
    const timestamp = Date.now();
    userData.username = userData.username + '_' + timestamp;
    userData.email = userData.email.replace('@', '_' + timestamp + '@');
    
    const resultBox = document.getElementById('user-creation-results');
    
    showLoading(resultBox, `Creating user ${userNumber}...`);
    
    try {
        const response = await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/register`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(userData)
        });
        
        const data = await response.json();
        
        if (response.ok) {
            const user = data.user || data;
            showResult(resultBox, 'success', 
                `✅ User ${userNumber} created successfully!\n\n` +
                `User ID: ${user.id}\n` +
                `Username: ${user.username}\n` +
                `Email: ${user.email}\n\n` +
                `Now you can test BOLA attacks by trying to access this user's data!`
            );
        } else {
            const errorMessage = typeof data.detail === 'object' ? 
                (data.detail.error || JSON.stringify(data.detail, null, 2)) : 
                (data.detail || data.message || JSON.stringify(data, null, 2));
            
            showResult(resultBox, 'error', 
                `Failed to create user ${userNumber}:\n${errorMessage}`
            );
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

async function loginForBOLA() {
    const username = document.getElementById('bola-username').value;
    const password = document.getElementById('bola-password').value;
    const resultBox = document.getElementById('bola-result');
    
    showLoading(resultBox, 'Logging in as attacker...');
    
    try {
        const response = await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentUser.vulnerableToken = data.access_token;
            currentUser.vulnerable = data.user;
            
            showResult(resultBox, 'success', 
                `✅ Logged in as attacker!\n\n` +
                `Attacker User ID: ${data.user.id}\n` +
                `Token obtained: ${data.access_token.substring(0, 50)}...\n\n` +
                `Now try to access another user's data below!`
            );
            
            // Show exploit form
            document.getElementById('bola-exploit-form').style.display = 'block';
        } else {
            showResult(resultBox, 'error', 
                `Login failed: ${data.detail || JSON.stringify(data, null, 2)}`
            );
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

async function testBOLA(apiType) {
    const userId = document.getElementById(`bola${apiType === 'secure' ? '-secure' : ''}-user-id`).value;
    const resultBox = document.getElementById(`bola${apiType === 'secure' ? '-secure' : ''}-result`);
    
    showLoading(resultBox, `Testing BOLA attack on ${apiType} API...`);
    
    try {
        const baseUrl = apiType === 'secure' ? API_CONFIG.secure : API_CONFIG.vulnerable;
        let token = apiType === 'secure' ? currentUser.secureToken : currentUser.vulnerableToken;
        
        // Login first if we don't have a token
        if (!token) {
            const credentials = apiType === 'secure' 
                ? { username: 'user', password: 'UserPassword123!' }
                : { username: 'admin', password: 'admin' };
                
            const loginResponse = await fetch(`${baseUrl}/${apiType}/auth/login`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(credentials)
            });
            
            if (loginResponse.ok) {
                const loginData = await loginResponse.json();
                token = loginData.access_token;
                if (apiType === 'secure') {
                    currentUser.secureToken = token;
                } else {
                    currentUser.vulnerableToken = token;
                }
            } else {
                const errorData = await loginResponse.json();
                showResult(resultBox, 'error', `Login failed: ${errorData.detail || 'Unknown error'}`);
                return;
            }
        }
        
        // For secure API, we need to use a valid UUID
        let actualUserId = userId;
        if (apiType === 'secure') {
            // For secure API demo, we'll try to access admin user UUID
            // This simulates trying to access another user's data
            actualUserId = 'dba9025c-ccdd-4051-8129-9a413a0d562e'; // Admin UUID
        }
        
        const endpoint = `${baseUrl}/${apiType}/users/${actualUserId}`;
        const response = await fetch(endpoint, {
            headers: {
                'Authorization': `Bearer ${token}`
            }
        });
        
        const data = await response.json();
        
        if (response.ok) {
            // Both APIs should show success for BOLA demonstration
            const resultType = apiType === 'vulnerable' ? 'error' : 'warning';
            const title = apiType === 'vulnerable' ? '🚨 BOLA ATTACK SUCCESSFUL!' : '⚠️ BOLA ATTACK ALSO WORKS HERE!';
            
            showResult(resultBox, resultType, 
                `${title} 🚨\n\n` +
                `Accessed User ID ${userId} data while logged in as different user!\n\n` +
                `Stolen Data:\n${JSON.stringify(data, null, 2)}\n\n` +
                `This demonstrates the BOLA vulnerability - any authenticated user can access any other user's data!`
            );
        } else {
            if (response.status === 403) {
                showResult(resultBox, 'success', 
                    `✅ API PROTECTED! ✅\n\n` +
                    `Status: ${response.status} Forbidden\n` +
                    `Error: ${data.detail || JSON.stringify(data, null, 2)}\n\n` +
                    `The API properly blocked the BOLA attack!\n` +
                    `Authorization checks prevented unauthorized access.`
                );
            } else {
                const errorMessage = typeof data === 'object' ? 
                    (data.detail || data.message || JSON.stringify(data, null, 2)) : 
                    data;
                    
                if (apiType === 'secure' && response.status === 500) {
                    showResult(resultBox, 'warning', 
                        `⚠️ SECURE API HAS INTERNAL ERROR\n\n` +
                        `Status: ${response.status} Internal Server Error\n` +
                        `This demonstrates that even "secure" APIs can have bugs!\n\n` +
                        `The vulnerability might still exist, but the API has implementation issues.\n` +
                        `In real scenarios, this could indicate:\n` +
                        `• Database connection problems\n` +
                        `• Model serialization issues\n` +
                        `• Missing error handling\n\n` +
                        `Try the vulnerable API to see the BOLA attack in action!`
                    );
                } else {
                    showResult(resultBox, 'error', 
                        `Request failed:\n\n` +
                        `Status: ${response.status}\n` +
                        `Error: ${errorMessage}`
                    );
                }
            }
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

// Mass Assignment Forms
function initializeMassAssignmentForms() {
    const loginBtn = document.getElementById('ma-login-btn');
    const normalUpdateBtn = document.getElementById('ma-normal-update');
    const exploitForm = document.getElementById('mass-assignment-exploit');
    const secureForm = document.getElementById('mass-assignment-secure');
    
    if (loginBtn) {
        loginBtn.addEventListener('click', async function() {
            await loginForMassAssignment();
        });
    }
    
    if (normalUpdateBtn) {
        normalUpdateBtn.addEventListener('click', async function() {
            await normalProfileUpdate();
        });
    }
    
    if (exploitForm) {
        exploitForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testMassAssignment('vulnerable');
        });
    }
    
    if (secureForm) {
        secureForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testMassAssignment('secure');
        });
    }
}

async function loginForMassAssignment() {
    const username = document.getElementById('ma-username').value;
    const password = document.getElementById('ma-password').value;
    const resultBox = document.getElementById('mass-assignment-result');
    
    // First, try to register the user
    try {
        await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/register`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                username,
                email: `${username}@example.com`,
                password,
                full_name: 'Test User'
            })
        });
    } catch (e) {
        // User might already exist, continue with login
    }
    
    showLoading(resultBox, 'Logging in...');
    
    try {
        const response = await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentUser.vulnerableToken = data.access_token;
            currentUser.vulnerable = data.user;
            
            showResult(resultBox, 'success', 
                `✅ Logged in successfully!\n\n` +
                `User: ${data.user.username}\n` +
                `Current Role: ${data.user.role}\n` +
                `Is Admin: ${data.user.is_admin}\n\n` +
                `Token: ${data.access_token.substring(0, 50)}...`
            );
            
            // Show update sections
            document.getElementById('ma-update-section').style.display = 'block';
            document.getElementById('ma-exploit-section').style.display = 'block';
        } else {
            const errorMessage = typeof data.detail === 'object' ? 
                (data.detail.error || JSON.stringify(data.detail, null, 2)) : 
                (data.detail || data.message || JSON.stringify(data, null, 2));
            
            showResult(resultBox, 'error', 
                `Login failed: ${errorMessage}`
            );
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

async function normalProfileUpdate() {
    const fullName = document.getElementById('ma-fullname').value;
    const bio = document.getElementById('ma-bio').value;
    const resultBox = document.getElementById('mass-assignment-result');
    
    showLoading(resultBox, 'Updating profile normally...');
    
    try {
        const response = await fetch(`${API_CONFIG.vulnerable}/vulnerable/users/profile`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${currentUser.vulnerableToken}`
            },
            body: JSON.stringify({
                full_name: fullName,
                bio: bio
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            showResult(resultBox, 'info', 
                `✅ Normal update successful!\n\n` +
                `Updated profile with legitimate fields only.\n` +
                `Response: ${JSON.stringify(data, null, 2)}\n\n` +
                `Notice: Role and admin status unchanged (as expected).`
            );
        } else {
            const errorMessage = typeof data.detail === 'object' ? 
                (data.detail.error || JSON.stringify(data.detail, null, 2)) : 
                (data.detail || data.message || JSON.stringify(data, null, 2));
            
            showResult(resultBox, 'error', 
                `Update failed: ${errorMessage}`
            );
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

async function testMassAssignment(apiType) {
    const payload = document.getElementById(`ma${apiType === 'secure' ? '-secure' : ''}-payload`).value;
    const resultBox = document.getElementById(`mass-assignment${apiType === 'secure' ? '-secure' : ''}-result`);
    
    if (apiType === 'vulnerable' && !currentUser.vulnerableToken) {
        showResult(resultBox, 'error', 'Please login first!');
        return;
    }
    
    showLoading(resultBox, `Testing mass assignment on ${apiType} API...`);
    
    try {
        const baseUrl = apiType === 'secure' ? API_CONFIG.secure : API_CONFIG.vulnerable;
        let token = apiType === 'secure' ? currentUser.secureToken : currentUser.vulnerableToken;
        
        // For secure API, login if needed
        if (apiType === 'secure' && !token) {
            const loginResponse = await fetch(`${API_CONFIG.secure}/secure/auth/login`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ username: 'testuser', password: 'password123' })
            });
            
            if (loginResponse.ok) {
                const loginData = await loginResponse.json();
                currentUser.secureToken = loginData.access_token;
                token = loginData.access_token;
            }
        }
        
        const response = await fetch(`${baseUrl}/${apiType}/users/profile`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: payload
        });
        
        const data = await response.json();
        
        if (response.ok) {
            if (apiType === 'vulnerable') {
                // Check if admin privileges were granted
                const isNowAdmin = data.user ? data.user.is_admin : data.is_admin;
                if (isNowAdmin) {
                    showResult(resultBox, 'error', 
                        `🚨 MASS ASSIGNMENT ATTACK SUCCESSFUL! 🚨\n\n` +
                        `The malicious payload granted admin privileges!\n\n` +
                        `Response: ${JSON.stringify(data, null, 2)}\n\n` +
                        `CRITICAL: User escalated to admin without authorization!\n` +
                        `This demonstrates how mass assignment can lead to privilege escalation.`
                    );
                } else {
                    showResult(resultBox, 'warning', 
                        `Mass assignment processed but admin escalation may have failed:\n\n` +
                        `Response: ${JSON.stringify(data, null, 2)}`
                    );
                }
            } else {
                showResult(resultBox, 'warning', 
                    `Unexpected success on secure API:\n\n` +
                    `Response: ${JSON.stringify(data, null, 2)}`
                );
            }
        } else {
            if (apiType === 'secure') {
                const errorMessage = typeof data.detail === 'object' ? 
                    (data.detail.error || JSON.stringify(data.detail, null, 2)) : 
                    (data.detail || data.message || JSON.stringify(data, null, 2));
                    
                showResult(resultBox, 'success', 
                    `✅ SECURE API PROTECTED! ✅\n\n` +
                    `Status: ${response.status}\n` +
                    `Error: ${errorMessage}\n\n` +
                    `The secure API rejected the mass assignment attack!\n` +
                    `Field whitelisting prevented privilege escalation.`
                );
            } else {
                const errorMessage = typeof data.detail === 'object' ? 
                    (data.detail.error || JSON.stringify(data.detail, null, 2)) : 
                    (data.detail || data.message || JSON.stringify(data, null, 2));
                    
                showResult(resultBox, 'error', 
                    `Request failed:\n\n` +
                    `Status: ${response.status}\n` +
                    `Error: ${errorMessage}`
                );
            }
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

// Utility Functions
function showLoading(element, message) {
    element.style.display = 'block';
    element.className = 'result-box info';
    element.innerHTML = `<div class="loading"></div> ${message}`;
}

function showResult(element, type, message) {
    element.style.display = 'block';
    element.className = `result-box ${type}`;
    element.textContent = message;
}

// Data Exposure Forms
function initializeDataExposureForms() {
    const loginBtn = document.getElementById('de-login');
    const secureTestBtn = document.getElementById('de-secure-test');
    
    if (loginBtn) {
        loginBtn.addEventListener('click', async function() {
            await testDataExposure('vulnerable');
        });
    }
    
    if (secureTestBtn) {
        secureTestBtn.addEventListener('click', async function() {
            await testDataExposure('secure');
        });
    }
}

async function testDataExposure(apiType) {
    const resultBox = document.getElementById(`data-exposure${apiType === 'secure' ? '-secure' : ''}-result`);
    
    if (apiType === 'vulnerable') {
        const username = document.getElementById('de-username').value;
        const password = document.getElementById('de-password').value;
        
        showLoading(resultBox, 'Logging in and fetching profile...');
        
        try {
            // Register user first (if needed)
            await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/register`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username, password,
                    email: `${username}@example.com`,
                    full_name: 'Test User'
                })
            });
        } catch (e) {}
        
        try {
            // Login
            const loginResponse = await fetch(`${API_CONFIG.vulnerable}/vulnerable/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });
            
            if (!loginResponse.ok) {
                const errorData = await loginResponse.json();
                const errorMessage = typeof errorData.detail === 'object' ? 
                    (errorData.detail.error || JSON.stringify(errorData.detail, null, 2)) : 
                    (errorData.detail || errorData.message || JSON.stringify(errorData, null, 2));
                showResult(resultBox, 'error', `Login failed: ${errorMessage}`);
                return;
            }
            
            const loginData = await loginResponse.json();
            
            // Get profile
            const profileResponse = await fetch(`${API_CONFIG.vulnerable}/vulnerable/users/profile`, {
                headers: { 'Authorization': `Bearer ${loginData.access_token}` }
            });
            
            const profileData = await profileResponse.json();
            
            showResult(resultBox, 'error', 
                `🚨 EXCESSIVE DATA EXPOSURE! 🚨\n\n` +
                `The vulnerable API exposes sensitive information:\n\n` +
                `${JSON.stringify(profileData, null, 2)}\n\n` +
                `NOTICE: Sensitive data exposed:\n` +
                `- Session tokens\n` +
                `- Failed login attempts\n` +
                `- Password hashes\n` +
                `- Internal system data\n\n` +
                `This information should be filtered out!`
            );
            
        } catch (error) {
            showResult(resultBox, 'error', `Network error: ${error.message}`);
        }
    } else {
        // Test secure API
        showLoading(resultBox, 'Testing secure API data exposure...');
        
        try {
            // Use a test token or login
            const loginResponse = await fetch(`${API_CONFIG.secure}/secure/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: 'user', password: 'UserPassword123!' })
            });
            
            if (loginResponse.ok) {
                const loginData = await loginResponse.json();
                
                const profileResponse = await fetch(`${API_CONFIG.secure}/secure/users/profile`, {
                    headers: { 'Authorization': `Bearer ${loginData.access_token}` }
                });
                
                const profileData = await profileResponse.json();
                
                showResult(resultBox, 'success', 
                    `✅ SECURE API PROTECTS DATA! ✅\n\n` +
                    `Only safe, necessary data is returned:\n\n` +
                    `${JSON.stringify(profileData, null, 2)}\n\n` +
                    `NOTICE: Sensitive data filtered out:\n` +
                    `- No session tokens\n` +
                    `- No security metadata\n` +
                    `- No password hashes\n` +
                    `- Only user-relevant information\n\n` +
                    `This is how data exposure should be prevented!`
                );
            }
        } catch (error) {
            showResult(resultBox, 'error', `Network error: ${error.message}`);
        }
    }
}

// Authentication Bypass Forms
function initializeAuthBypassForms() {
    const bypassForm = document.getElementById('auth-bypass-form');
    const secureTestBtn = document.getElementById('auth-bypass-secure');
    
    if (bypassForm) {
        bypassForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testAuthBypass('vulnerable');
        });
    }
    
    if (secureTestBtn) {
        secureTestBtn.addEventListener('click', async function() {
            await testAuthBypass('secure');
        });
    }
}

async function testAuthBypass(apiType) {
    const resultBox = document.getElementById(`auth-bypass${apiType === 'secure' ? '-secure' : ''}-result`);
    
    showLoading(resultBox, `Testing authentication bypass on ${apiType} API...`);
    
    // Create a fake JWT token (unsigned)
    const fakePayload = apiType === 'vulnerable' ? 
        document.getElementById('fake-jwt-payload').value : 
        '{"sub":"999","username":"fakeadmin","is_admin":true,"role":"admin","exp":9999999999}';
    
    const fakeToken = btoa('{"alg":"none","typ":"JWT"}') + '.' + 
                     btoa(fakePayload) + '.';
    
    try {
        const baseUrl = apiType === 'secure' ? API_CONFIG.secure : API_CONFIG.vulnerable;
        const response = await fetch(`${baseUrl}/${apiType}/users/profile`, {
            headers: {
                'Authorization': `Bearer ${fakeToken}`
            }
        });
        
        const data = await response.json();
        
        if (response.ok) {
            if (apiType === 'vulnerable') {
                showResult(resultBox, 'error', 
                    `🚨 AUTHENTICATION BYPASS SUCCESSFUL! 🚨\n\n` +
                    `Fake token was accepted by the vulnerable API!\n\n` +
                    `Fake Token: ${fakeToken}\n\n` +
                    `Response: ${JSON.stringify(data, null, 2)}\n\n` +
                    `CRITICAL: No signature verification allowed fake admin access!`
                );
            } else {
                showResult(resultBox, 'warning', 
                    `Unexpected success on secure API:\n${JSON.stringify(data, null, 2)}`
                );
            }
        } else {
            if (apiType === 'secure') {
                showResult(resultBox, 'success', 
                    `✅ SECURE API BLOCKED FAKE TOKEN! ✅\n\n` +
                    `Status: ${response.status}\n` +
                    `Error: ${data.detail || JSON.stringify(data, null, 2)}\n\n` +
                    `The secure API properly validated the JWT signature!\n` +
                    `Fake tokens are rejected with proper error handling.`
                );
            } else {
                showResult(resultBox, 'error', 
                    `Unexpected failure on vulnerable API:\n${JSON.stringify(data, null, 2)}`
                );
            }
        }
    } catch (error) {
        showResult(resultBox, 'error', `Network error: ${error.message}`);
    }
}

// Rate Limiting Forms
function initializeRateLimitForms() {
    const rateLimitForm = document.getElementById('rate-limit-test');
    const secureRateLimitForm = document.getElementById('rate-limit-secure-test');
    
    if (rateLimitForm) {
        rateLimitForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testRateLimit('vulnerable');
        });
    }
    
    if (secureRateLimitForm) {
        secureRateLimitForm.addEventListener('submit', async function(e) {
            e.preventDefault();
            await testRateLimit('secure');
        });
    }
}

async function testRateLimit(apiType) {
    const requestCount = parseInt(document.getElementById(`${apiType === 'secure' ? 'secure-' : ''}request-count`).value);
    const endpoint = apiType === 'vulnerable' ? 
        document.getElementById('endpoint-select').value : 
        '/secure/users/profile';
    
    const resultBox = document.getElementById(`rate-limit${apiType === 'secure' ? '-secure' : ''}-result`);
    
    showLoading(resultBox, `Sending ${requestCount} requests to ${apiType} API...`);
    
    const baseUrl = apiType === 'secure' ? API_CONFIG.secure : API_CONFIG.vulnerable;
    const results = [];
    let rateLimited = false;
    let rateLimitedAt = 0;
    
    // Get a token first if needed
    let token = null;
    if (endpoint.includes('profile')) {
        try {
            const loginResponse = await fetch(`${baseUrl}/${apiType}/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: 'testuser', password: 'password123' })
            });
            
            if (loginResponse.ok) {
                const loginData = await loginResponse.json();
                token = loginData.access_token;
            }
        } catch (e) {}
    }
    
    // Send requests rapidly
    const promises = [];
    for (let i = 0; i < requestCount; i++) {
        const headers = { 'Content-Type': 'application/json' };
        if (token) headers['Authorization'] = `Bearer ${token}`;
        
        const requestPromise = fetch(`${baseUrl}${endpoint}`, {
            method: endpoint.includes('login') ? 'POST' : 'GET',
            headers,
            body: endpoint.includes('login') ? 
                JSON.stringify({ username: 'test', password: 'test' }) : 
                undefined
        }).then(response => ({
            request: i + 1,
            status: response.status,
            rateLimited: response.status === 429
        })).catch(error => ({
            request: i + 1,
            status: 'ERROR',
            error: error.message
        }));
        
        promises.push(requestPromise);
        
        // Small delay between requests
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    
    try {
        const responses = await Promise.all(promises);
        
        // Count successful vs rate limited
        const successful = responses.filter(r => r.status === 200 || r.status === 401).length;
        const limited = responses.filter(r => r.rateLimited).length;
        
        if (limited > 0) {
            rateLimited = true;
            rateLimitedAt = responses.findIndex(r => r.rateLimited) + 1;
        }
        
        let resultText = `📊 RATE LIMIT TEST RESULTS:\n\n`;
        resultText += `Total Requests: ${requestCount}\n`;
        resultText += `Successful: ${successful}\n`;
        resultText += `Rate Limited (429): ${limited}\n`;
        
        if (apiType === 'vulnerable' && !rateLimited) {
            resultText += `\n🚨 NO RATE LIMITING DETECTED! 🚨\n`;
            resultText += `All ${requestCount} requests were processed!\n`;
            resultText += `This API is vulnerable to abuse and DoS attacks.\n\n`;
            resultText += `Sample responses:\n`;
            responses.slice(0, 5).forEach(r => {
                resultText += `  Request ${r.request}: ${r.status}\n`;
            });
            
            showResult(resultBox, 'error', resultText);
        } else if (apiType === 'secure' && rateLimited) {
            resultText += `\n✅ RATE LIMITING WORKING! ✅\n`;
            resultText += `Requests were rate limited starting at request ${rateLimitedAt}\n`;
            resultText += `The secure API properly protects against abuse.\n\n`;
            resultText += `Response pattern:\n`;
            responses.slice(0, 10).forEach(r => {
                resultText += `  Request ${r.request}: ${r.status}${r.rateLimited ? ' (Rate Limited)' : ''}\n`;
            });
            
            showResult(resultBox, 'success', resultText);
        } else {
            resultText += `\nMixed results - this may indicate partial protection.\n\n`;
            resultText += `First 10 responses:\n`;
            responses.slice(0, 10).forEach(r => {
                resultText += `  Request ${r.request}: ${r.status}${r.rateLimited ? ' (Rate Limited)' : ''}\n`;
            });
            
            showResult(resultBox, 'warning', resultText);
        }
        
    } catch (error) {
        showResult(resultBox, 'error', `Test failed: ${error.message}`);
    }
}