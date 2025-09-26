"""
Initial Database Schema Migration
Creates tables for both vulnerable and secure versions
"""
from sqlalchemy import text
from src.shared.database import vulnerable_db, secure_db, Base


def create_vulnerable_tables():
    """Create tables for vulnerable version"""
    # Import models to register them with Base
    from src.vulnerable.models.user import User as VulnerableUser
    from src.vulnerable.models.task import Task as VulnerableTask
    
    # Create all tables
    Base.metadata.create_all(bind=vulnerable_db.engine)
    
    print("Created vulnerable database tables")


def create_secure_tables():
    """Create tables for secure version"""
    # Import models to register them with Base
    from src.secure.models.user import User as SecureUser
    from src.secure.models.task import Task as SecureTask
    
    # Create all tables
    Base.metadata.create_all(bind=secure_db.engine)
    
    print("Created secure database tables")


def seed_vulnerable_data():
    """Seed vulnerable database with test data"""
    from src.vulnerable.models.user import User as VulnerableUser
    from src.vulnerable.models.task import Task as VulnerableTask
    
    session = vulnerable_db.SessionLocal()
    
    try:
        # Create admin user with weak password
        admin_user = VulnerableUser(
            username="admin",
            email="admin@example.com",
            full_name="Administrator",
            is_admin=True,
            role="admin"
        )
        admin_user.set_password("admin")  # Weak default password
        session.add(admin_user)
        
        # Create regular user
        regular_user = VulnerableUser(
            username="user",
            email="user@example.com",
            full_name="Regular User"
        )
        regular_user.set_password("password")  # Weak password
        session.add(regular_user)
        
        session.commit()
        
        # Create some tasks
        admin_task = VulnerableTask(
            title="Admin Task",
            description="This is an admin task",
            priority="high",
            owner_id=admin_user.id
        )
        session.add(admin_task)
        
        user_task = VulnerableTask(
            title="User Task", 
            description="This is a user task",
            priority="medium",
            owner_id=regular_user.id
        )
        session.add(user_task)
        
        session.commit()
        print("Seeded vulnerable database with test data")
        
    except Exception as e:
        session.rollback()
        print(f"Error seeding vulnerable data: {e}")
    finally:
        session.close()


def seed_secure_data():
    """Seed secure database with test data"""
    from src.secure.models.user import User as SecureUser
    from src.secure.models.task import Task as SecureTask
    
    session = secure_db.SessionLocal()
    
    try:
        # Create admin user with strong password
        admin_user = SecureUser(
            username="admin",
            email="admin@example.com",
            password="AdminPassword123!",  # Strong password
            full_name="Administrator"
        )
        # Set admin privileges through protected method
        admin_user._is_admin = True
        admin_user._role = "admin"
        session.add(admin_user)
        
        # Create regular user
        regular_user = SecureUser(
            username="user",
            email="user@example.com",
            password="UserPassword123!",  # Strong password
            full_name="Regular User"
        )
        session.add(regular_user)
        
        session.commit()
        
        # Create some tasks
        admin_task = SecureTask(
            title="Admin Task",
            description="This is an admin task",
            priority="high",
            owner_id=admin_user.id
        )
        session.add(admin_task)
        
        user_task = SecureTask(
            title="User Task",
            description="This is a user task", 
            priority="medium",
            owner_id=regular_user.id
        )
        session.add(user_task)
        
        session.commit()
        print("Seeded secure database with test data")
        
    except Exception as e:
        session.rollback()
        print(f"Error seeding secure data: {e}")
    finally:
        session.close()


def run_migration():
    """Run the complete migration"""
    print("Starting database migration...")
    
    try:
        create_vulnerable_tables()
        create_secure_tables()
        
        seed_vulnerable_data()
        seed_secure_data()
        
        print("Database migration completed successfully!")
        
    except Exception as e:
        print(f"Migration failed: {e}")
        raise


if __name__ == "__main__":
    run_migration()