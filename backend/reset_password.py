import sys
import os
from werkzeug.security import generate_password_hash
from app import app, db, User

def reset_password(username, new_password):
    with app.app_context():
        user = User.query.filter_by(username=username).first()
        if user:
            print(f"Found user: {user.username}")
            user.password_hash = generate_password_hash(new_password)
            db.session.commit()
            print(f"Password for '{username}' has been updated to '{new_password}'.")
        else:
            print(f"User '{username}' not found. Creating new admin user.")
            new_user = User(
                username=username,
                email="admin@deepguard.local",
                role="Administrator",
                password_hash=generate_password_hash(new_password)
            )
            db.session.add(new_user)
            db.session.commit()
            print(f"Created new user '{username}' with password '{new_password}'.")

if __name__ == "__main__":
    reset_password("admin", "admin123")
    reset_password("analyst", "analyst123") # Also reset a normal user
