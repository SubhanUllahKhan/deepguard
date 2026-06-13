#!/usr/bin/env python
"""Initialize database with CAPA column"""

from app import app, db

with app.app_context():
    db.create_all()
    print("✓ Database initialized with CAPA support")
