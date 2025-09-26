#!/bin/bash

# API Security Playground - Development Setup Script
# This script sets up the development environment

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PYTHON_VERSION="3.11"
NODE_VERSION="18"
VENV_DIR="venv"

# Logging
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"
}

error_exit() {
    echo -e "${RED}ERROR: $1${NC}" >&2
    exit 1
}

print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Banner
print_banner() {
    echo -e "${BLUE}"
    echo "================================================"
    echo "  API Security Playground - Development Setup"
    echo "================================================"
    echo -e "${NC}"
}

# Check Python version
check_python() {
    print_status "Checking Python installation..."
    
    if command -v python3 &> /dev/null; then
        local py_version=$(python3 --version | grep -oE '[0-9]+\.[0-9]+')
        local required_version="3.11"
        
        if printf '%s\n%s\n' "$required_version" "$py_version" | sort -V -C; then
            print_success "Python $py_version found (>= $required_version required)"
        else
            print_warning "Python $py_version found but $required_version+ recommended"
        fi
    else
        error_exit "Python 3 is not installed. Please install Python $PYTHON_VERSION+"
    fi
}

# Check Node.js version
check_node() {
    print_status "Checking Node.js installation (optional)..."
    
    if command -v node &> /dev/null; then
        local node_version=$(node --version | grep -oE '[0-9]+')
        if [[ $node_version -ge $NODE_VERSION ]]; then
            print_success "Node.js v$(node --version) found"
        else
            print_warning "Node.js v$(node --version) found but v$NODE_VERSION+ recommended"
        fi
    else
        print_warning "Node.js not found. Some optional tools may not work."
    fi
}

# Check Docker
check_docker() {
    print_status "Checking Docker installation..."
    
    if command -v docker &> /dev/null; then
        if docker info &> /dev/null; then
            print_success "Docker is installed and running"
        else
            print_warning "Docker is installed but not running"
        fi
    else
        print_warning "Docker not found. Install Docker for containerized deployment."
    fi
    
    if command -v docker-compose &> /dev/null; then
        print_success "Docker Compose is available"
    else
        print_warning "Docker Compose not found. Install for easy container orchestration."
    fi
}

# Create virtual environment
create_venv() {
    print_status "Creating Python virtual environment..."
    
    if [[ -d "$VENV_DIR" ]]; then
        print_warning "Virtual environment already exists. Skipping creation."
        return 0
    fi
    
    python3 -m venv "$VENV_DIR" || error_exit "Failed to create virtual environment"
    print_success "Virtual environment created: $VENV_DIR"
}

# Activate virtual environment
activate_venv() {
    print_status "Activating virtual environment..."
    
    if [[ ! -f "$VENV_DIR/bin/activate" ]]; then
        error_exit "Virtual environment not found. Run create_venv first."
    fi
    
    source "$VENV_DIR/bin/activate"
    print_success "Virtual environment activated"
}

# Install Python dependencies
install_python_deps() {
    print_status "Installing Python dependencies..."
    
    # Upgrade pip first
    pip install --upgrade pip
    
    # Install requirements
    if [[ -f "requirements.txt" ]]; then
        pip install -r requirements.txt || error_exit "Failed to install requirements.txt"
        print_success "Requirements installed from requirements.txt"
    fi
    
    if [[ -f "requirements-dev.txt" ]]; then
        pip install -r requirements-dev.txt || error_exit "Failed to install requirements-dev.txt"
        print_success "Development requirements installed"
    fi
    
    # Install common development tools
    pip install pytest pytest-asyncio pytest-cov black isort flake8 mypy
    print_success "Development tools installed"
}

# Setup database
setup_database() {
    print_status "Setting up development database..."
    
    # Check if PostgreSQL is running
    if command -v psql &> /dev/null; then
        print_status "PostgreSQL found. You can use local PostgreSQL."
        print_status "Create database with: createdb api_security_dev"
    else
        print_status "PostgreSQL not found locally. Using Docker for database."
    fi
    
    # Create docker-compose for development
    if [[ ! -f "docker-compose.dev.yml" ]]; then
        cat > docker-compose.dev.yml << 'EOF'
version: '3.8'

services:
  postgres-dev:
    image: postgres:15
    environment:
      POSTGRES_USER: dev_user
      POSTGRES_PASSWORD: dev_password
      POSTGRES_DB: api_security_dev
    ports:
      - "5432:5432"
    volumes:
      - postgres_dev_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U dev_user -d api_security_dev"]
      interval: 10s
      timeout: 5s
      retries: 5

  redis-dev:
    image: redis:7-alpine
    command: redis-server --requirepass dev_redis_password
    ports:
      - "6379:6379"
    volumes:
      - redis_dev_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "dev_redis_password", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5

volumes:
  postgres_dev_data:
  redis_dev_data:
EOF
        print_success "Development docker-compose.yml created"
    fi
}

# Create environment files
create_env_files() {
    print_status "Creating environment files..."
    
    # Development environment
    if [[ ! -f ".env.dev" ]]; then
        cat > .env.dev << 'EOF'
# Development Environment Configuration

# Database Configuration
POSTGRES_USER=dev_user
POSTGRES_PASSWORD=dev_password
POSTGRES_DB=api_security_dev
POSTGRES_HOST=localhost
POSTGRES_PORT=5432

# Redis Configuration
REDIS_PASSWORD=dev_redis_password
REDIS_HOST=localhost
REDIS_PORT=6379

# JWT Configuration
JWT_SECRET_KEY=dev_jwt_secret_key_not_for_production
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30

# Security Configuration (weak for demo purposes)
BCRYPT_ROUNDS=4

# Application Configuration
DEBUG=true
TESTING=false
LOG_LEVEL=DEBUG

# API URLs
VULNERABLE_API_URL=http://localhost:8001
SECURE_API_URL=http://localhost:8000
EOF
        print_success "Development environment file created: .env.dev"
    fi
    
    # Testing environment
    if [[ ! -f ".env.test" ]]; then
        cat > .env.test << 'EOF'
# Test Environment Configuration

# Database Configuration (using SQLite for tests)
DATABASE_URL=sqlite:///./test.db

# Redis Configuration (optional for tests)
REDIS_URL=redis://localhost:6379/1

# JWT Configuration
JWT_SECRET_KEY=test_jwt_secret_key
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=5

# Security Configuration
BCRYPT_ROUNDS=4

# Application Configuration
DEBUG=false
TESTING=true
LOG_LEVEL=WARNING
EOF
        print_success "Test environment file created: .env.test"
    fi
}

# Setup pre-commit hooks
setup_pre_commit() {
    print_status "Setting up pre-commit hooks..."
    
    if command -v pre-commit &> /dev/null || pip show pre-commit &> /dev/null; then
        # Create .pre-commit-config.yaml
        if [[ ! -f ".pre-commit-config.yaml" ]]; then
            cat > .pre-commit-config.yaml << 'EOF'
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v4.4.0
    hooks:
      - id: trailing-whitespace
      - id: end-of-file-fixer
      - id: check-yaml
      - id: check-added-large-files
      - id: check-json
      - id: check-merge-conflict
      - id: debug-statements

  - repo: https://github.com/psf/black
    rev: 23.7.0
    hooks:
      - id: black
        args: [--line-length=88]

  - repo: https://github.com/pycqa/isort
    rev: 5.12.0
    hooks:
      - id: isort
        args: [--profile=black]

  - repo: https://github.com/pycqa/flake8
    rev: 6.0.0
    hooks:
      - id: flake8
        args: [--max-line-length=88, --extend-ignore=E203,W503]

  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.5.1
    hooks:
      - id: mypy
        additional_dependencies: [types-all]
        args: [--ignore-missing-imports]
EOF
        fi
        
        # Install pre-commit hooks
        pre-commit install || pip install pre-commit && pre-commit install
        print_success "Pre-commit hooks installed"
    else
        print_warning "Pre-commit not available. Install with: pip install pre-commit"
    fi
}

# Create development scripts
create_dev_scripts() {
    print_status "Creating development scripts..."
    
    # Development server script
    cat > run_dev.sh << 'EOF'
#!/bin/bash
# Development server runner

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}Starting API Security Playground Development Servers${NC}"

# Activate virtual environment
if [[ -f "venv/bin/activate" ]]; then
    source venv/bin/activate
    echo "Virtual environment activated"
fi

# Start database services
echo "Starting database services..."
docker-compose -f docker-compose.dev.yml up -d postgres-dev redis-dev

# Wait for services
sleep 5

# Run database migrations
echo "Running database migrations..."
export DATABASE_URL="postgresql://dev_user:dev_password@localhost:5432/api_security_dev"
alembic upgrade head 2>/dev/null || echo "Migrations may not be available yet"

# Function to run server
run_server() {
    local port=$1
    local app_type=$2
    echo -e "${GREEN}Starting $app_type API on port $port${NC}"
    python -m src.main --port $port --app-type $app_type
}

# Start both servers in background
run_server 8000 secure &
SECURE_PID=$!

run_server 8001 vulnerable &
VULNERABLE_PID=$!

echo -e "${GREEN}Development servers started!${NC}"
echo "Secure API: http://localhost:8000"
echo "Vulnerable API: http://localhost:8001"
echo "API Docs: http://localhost:8000/docs"
echo ""
echo "Press Ctrl+C to stop servers"

# Wait for interrupt
trap "kill $SECURE_PID $VULNERABLE_PID; docker-compose -f docker-compose.dev.yml down; exit" INT
wait
EOF
    
    # Test runner script
    cat > run_tests.sh << 'EOF'
#!/bin/bash
# Test runner script

set -e

# Activate virtual environment
if [[ -f "venv/bin/activate" ]]; then
    source venv/bin/activate
fi

# Set test environment
export ENV_FILE=".env.test"

# Run tests with coverage
pytest tests/ -v --cov=src --cov-report=html --cov-report=term-missing

echo "Test coverage report generated in htmlcov/"
EOF
    
    # Linting script
    cat > lint.sh << 'EOF'
#!/bin/bash
# Code linting and formatting

set -e

# Activate virtual environment
if [[ -f "venv/bin/activate" ]]; then
    source venv/bin/activate
fi

echo "Running code formatters and linters..."

# Format code
echo "Formatting with black..."
black src/ tests/ --line-length=88

echo "Sorting imports with isort..."
isort src/ tests/ --profile=black

echo "Linting with flake8..."
flake8 src/ tests/ --max-line-length=88 --extend-ignore=E203,W503

echo "Type checking with mypy..."
mypy src/ --ignore-missing-imports || echo "Type checking completed with warnings"

echo "Code quality checks completed!"
EOF
    
    chmod +x run_dev.sh run_tests.sh lint.sh
    print_success "Development scripts created"
}

# Create VS Code configuration
create_vscode_config() {
    print_status "Creating VS Code configuration..."
    
    mkdir -p .vscode
    
    # Settings
    cat > .vscode/settings.json << 'EOF'
{
    "python.defaultInterpreterPath": "./venv/bin/python",
    "python.linting.enabled": true,
    "python.linting.flake8Enabled": true,
    "python.linting.mypyEnabled": true,
    "python.formatting.provider": "black",
    "python.formatting.blackArgs": ["--line-length=88"],
    "python.sortImports.args": ["--profile=black"],
    "editor.formatOnSave": true,
    "editor.codeActionsOnSave": {
        "source.organizeImports": true
    },
    "files.exclude": {
        "**/__pycache__": true,
        "**/*.pyc": true,
        ".pytest_cache": true,
        ".coverage": true,
        "htmlcov": true
    }
}
EOF
    
    # Launch configuration
    cat > .vscode/launch.json << 'EOF'
{
    "version": "0.2.0",
    "configurations": [
        {
            "name": "Secure API",
            "type": "python",
            "request": "launch",
            "program": "${workspaceFolder}/src/main.py",
            "args": ["--port", "8000", "--app-type", "secure"],
            "console": "integratedTerminal",
            "env": {
                "ENV_FILE": ".env.dev"
            }
        },
        {
            "name": "Vulnerable API",
            "type": "python",
            "request": "launch", 
            "program": "${workspaceFolder}/src/main.py",
            "args": ["--port", "8001", "--app-type", "vulnerable"],
            "console": "integratedTerminal",
            "env": {
                "ENV_FILE": ".env.dev"
            }
        },
        {
            "name": "Run Tests",
            "type": "python",
            "request": "launch",
            "module": "pytest",
            "args": ["tests/", "-v"],
            "console": "integratedTerminal",
            "env": {
                "ENV_FILE": ".env.test"
            }
        }
    ]
}
EOF
    
    # Tasks
    cat > .vscode/tasks.json << 'EOF'
{
    "version": "2.0.0",
    "tasks": [
        {
            "label": "Start Development Servers",
            "type": "shell",
            "command": "./run_dev.sh",
            "group": "build",
            "presentation": {
                "echo": true,
                "reveal": "always",
                "focus": false,
                "panel": "shared"
            }
        },
        {
            "label": "Run Tests",
            "type": "shell", 
            "command": "./run_tests.sh",
            "group": "test",
            "presentation": {
                "echo": true,
                "reveal": "always",
                "focus": false,
                "panel": "shared"
            }
        },
        {
            "label": "Lint Code",
            "type": "shell",
            "command": "./lint.sh",
            "group": "build",
            "presentation": {
                "echo": true,
                "reveal": "always", 
                "focus": false,
                "panel": "shared"
            }
        }
    ]
}
EOF
    
    print_success "VS Code configuration created"
}

# Print setup summary
print_setup_summary() {
    echo -e "${GREEN}"
    echo "================================================"
    echo "     DEVELOPMENT SETUP COMPLETED!"
    echo "================================================"
    echo -e "${NC}"
    
    echo "🐍 Python Environment:"
    echo "   • Virtual environment: $VENV_DIR"
    echo "   • Activate with: source $VENV_DIR/bin/activate"
    echo ""
    
    echo "🗃️  Environment Files:"
    echo "   • Development: .env.dev"
    echo "   • Testing: .env.test"
    echo ""
    
    echo "🚀 Development Scripts:"
    echo "   • Start servers: ./run_dev.sh"
    echo "   • Run tests: ./run_tests.sh"
    echo "   • Lint code: ./lint.sh"
    echo ""
    
    echo "🐳 Docker Services:"
    echo "   • Start: docker-compose -f docker-compose.dev.yml up -d"
    echo "   • Stop: docker-compose -f docker-compose.dev.yml down"
    echo ""
    
    echo "🔧 Next Steps:"
    echo "   1. Activate virtual environment: source $VENV_DIR/bin/activate"
    echo "   2. Start database services: docker-compose -f docker-compose.dev.yml up -d"
    echo "   3. Run development servers: ./run_dev.sh"
    echo "   4. Open browser to: http://localhost:8000/docs"
    echo "   5. Run tests: ./run_tests.sh"
    echo ""
    
    if command -v code &> /dev/null; then
        echo "💡 VS Code detected! Open project with: code ."
    fi
}

# Main setup function
main() {
    print_banner
    
    # Check prerequisites
    check_python
    check_node
    check_docker
    
    # Setup Python environment
    create_venv
    activate_venv
    install_python_deps
    
    # Setup project
    setup_database
    create_env_files
    setup_pre_commit
    create_dev_scripts
    create_vscode_config
    
    # Print summary
    print_setup_summary
}

# Handle command line arguments
case "${1:-setup}" in
    "setup")
        main
        ;;
    "venv")
        create_venv
        print_success "Virtual environment created. Activate with: source $VENV_DIR/bin/activate"
        ;;
    "install")
        if [[ ! -f "$VENV_DIR/bin/activate" ]]; then
            create_venv
        fi
        activate_venv
        install_python_deps
        ;;
    "clean")
        print_status "Cleaning development environment..."
        rm -rf "$VENV_DIR" __pycache__ .pytest_cache htmlcov .coverage
        docker-compose -f docker-compose.dev.yml down -v 2>/dev/null || true
        print_success "Development environment cleaned"
        ;;
    "help"|"-h"|"--help")
        echo "API Security Playground Development Setup"
        echo ""
        echo "Usage: $0 [command]"
        echo ""
        echo "Commands:"
        echo "  setup    - Full development setup (default)"
        echo "  venv     - Create virtual environment only"
        echo "  install  - Install Python dependencies only"
        echo "  clean    - Clean development environment"
        echo "  help     - Show this help message"
        ;;
    *)
        error_exit "Unknown command: $1. Use '$0 help' for usage information."
        ;;
esac