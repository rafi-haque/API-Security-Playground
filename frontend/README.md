# API Security Playground - Frontend

An interactive web interface for demonstrating and learning about API security vulnerabilities.

## 🎯 Features

### Interactive Vulnerability Demonstrations
- **SQL Injection**: Live SQL injection attacks with side-by-side secure/vulnerable comparisons
- **BOLA (Broken Object Level Authorization)**: User impersonation and unauthorized data access
- **Mass Assignment**: Privilege escalation through parameter pollution
- **Excessive Data Exposure**: Sensitive data leakage visualization
- **Authentication Bypass**: JWT token manipulation and weak validation
- **Rate Limiting**: DoS attack simulation and protection testing

### Educational Content
- Real code examples showing vulnerable vs secure implementations
- Detailed explanations of how each vulnerability works
- Step-by-step mitigation strategies
- Interactive exploit tools with live API testing

### User-Friendly Interface
- Responsive design that works on desktop and mobile
- Tabbed navigation for easy vulnerability exploration
- Real-time API status monitoring
- Color-coded results showing successful exploits vs blocked attacks
- Syntax-highlighted code examples

## 🚀 Quick Start

### Prerequisites
Make sure you have the API Security Playground APIs running:

```bash
# Terminal 1: Secure API
python -m src.shared.app_factory secure 8000

# Terminal 2: Vulnerable API  
python -m src.shared.app_factory vulnerable 8001
```

### Option 1: Using Python Server (Recommended)

```bash
# Terminal 3: Frontend
cd frontend
python server.py 3000
```

Then open http://localhost:3000 in your browser.

### Option 2: Using Node.js (if you have it installed)

```bash
cd frontend
npx serve -p 3000
```

### Option 3: Using any HTTP server

```bash
cd frontend
# Python 3
python -m http.server 3000

# Or PHP
php -S localhost:3000

# Or Node.js
node -e "require('http').createServer(require('fs').readFile.bind(null)).listen(3000)"
```

## 📖 How to Use

### 1. Check API Status
The header shows the status of both APIs:
- 🟢 **Online**: API is running and accessible
- 🔴 **Offline**: API is not responding

### 2. Navigate Through Vulnerabilities
Use the tabs to explore different OWASP API Security Top 10 vulnerabilities:
- **Overview**: General information and getting started
- **SQL Injection**: Database injection attacks
- **BOLA**: Authorization bypass attacks
- **Mass Assignment**: Parameter pollution attacks
- **Data Exposure**: Information disclosure issues
- **Auth Bypass**: Authentication circumvention
- **Rate Limiting**: Resource abuse protection

### 3. Try the Exploits
Each vulnerability section contains:
- **Vulnerable Implementation**: Shows the flawed code and allows you to exploit it
- **Secure Implementation**: Shows the fixed code and demonstrates the protection
- **Explanations**: Details about how the vulnerability works and how to fix it

### 4. Compare Results
The interface shows side-by-side comparisons:
- 🚨 **Red**: Successful exploit on vulnerable API
- ✅ **Green**: Blocked attack on secure API
- ⚠️ **Yellow**: Partial success or warnings
- ℹ️ **Blue**: Informational messages

## 🔧 Technical Details

### File Structure
```
frontend/
├── index.html          # Main HTML interface
├── styles.css          # CSS styling and responsive design
├── app.js              # JavaScript functionality and API calls
├── server.py           # Simple Python HTTP server with CORS
└── README.md           # This file
```

### API Integration
The frontend makes HTTP requests to both API versions:
- **Vulnerable API**: `http://localhost:8001/vulnerable/*`
- **Secure API**: `http://localhost:8000/secure/*`

### CORS Handling
The Python server includes CORS headers to allow cross-origin requests to the APIs.

## 🎓 Educational Flow

### Beginner Path
1. Start with **Overview** to understand the setup
2. Try **SQL Injection** - easiest to understand and demonstrate
3. Move to **BOLA** - shows authorization issues clearly
4. Explore **Data Exposure** - visualizes information leakage

### Advanced Path
1. **Mass Assignment** - parameter manipulation attacks
2. **Auth Bypass** - JWT token vulnerabilities
3. **Rate Limiting** - resource abuse and DoS protection

### For Each Vulnerability
1. **Read the explanation** - understand what the vulnerability is
2. **Review the vulnerable code** - see how the flaw is introduced
3. **Try the exploit** - execute the attack on the vulnerable API
4. **Test the secure version** - see how the protection works
5. **Study the mitigation** - understand the security controls

## 🛠️ Customization

### Adding New Vulnerabilities
1. **Add HTML section** in `index.html`:
```html
<section id="new-vuln" class="vulnerability-section">
    <!-- Vulnerability content -->
</section>
```

2. **Add navigation tab**:
```html
<li><a href="#new-vuln" class="nav-link">New Vulnerability</a></li>
```

3. **Add JavaScript functionality** in `app.js`:
```javascript
function initializeNewVulnForms() {
    // Form handling code
}
```

4. **Add CSS styling** in `styles.css` if needed

### Modifying API Endpoints
Update the `API_CONFIG` object in `app.js`:
```javascript
const API_CONFIG = {
    secure: 'http://your-secure-api:port',
    vulnerable: 'http://your-vulnerable-api:port'
};
```

### Styling Changes
The CSS uses CSS Grid and Flexbox for responsive layout. Key classes:
- `.vulnerability-section` - Main content areas
- `.demo-container` - Side-by-side comparison layout
- `.exploit-form` - Interactive form styling
- `.result-box` - Response display areas

## 🚨 Security Notes

### For Educational Use Only
This frontend is designed for educational purposes in controlled environments:
- **Never use in production**: Contains intentional security demonstrations
- **Local network only**: APIs should not be exposed to the internet
- **Controlled environment**: Use in isolated development/training environments

### Safe Testing Environment
- All exploits target localhost APIs only
- No external network requests are made
- All data stays within your local environment
- APIs use SQLite databases (file-based, local)

## 🐛 Troubleshooting

### Frontend Not Loading
- Check that you're serving from the `frontend/` directory
- Verify the HTTP server is running on the correct port
- Check browser console for JavaScript errors

### API Connection Issues
- Ensure both APIs are running and healthy:
  ```bash
  curl http://localhost:8000/health
  curl http://localhost:8001/health
  ```
- Check for CORS errors in browser console
- Verify API endpoints match the configuration in `app.js`

### Exploits Not Working
- Check that test users exist (the frontend creates them automatically)
- Verify API responses in browser Developer Tools Network tab
- Some exploits require specific setup steps (follow the on-screen instructions)

### Browser Compatibility
- Modern browsers required (Chrome 90+, Firefox 90+, Safari 14+)
- JavaScript must be enabled
- Local storage is used for some functionality

## 📚 Learning Resources

### OWASP References
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [API Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

### Related Topics
- Web Application Security
- REST API Security
- JWT Token Security
- SQL Injection Prevention
- Authorization Design Patterns

## 🤝 Contributing

To add new vulnerability demonstrations:
1. Add the vulnerability to the main API codebase
2. Create the frontend interface following the existing patterns
3. Add educational content explaining the vulnerability
4. Test with both secure and vulnerable API versions
5. Update this documentation

## 📄 License

Same as the main API Security Playground project - MIT License for educational use.