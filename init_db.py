from app import app, db, encryption_manager

with app.app_context():
    db.create_all()
    print("Database tables created successfully.")

encryption_manager._ensure_key_exists()

print("Encryption key created successfully.")
print("Initialization complete.")