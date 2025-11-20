import hashlib
import json
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

USER_FILE = 'users.json'

def hash_password(password, salt=None):
    if salt is None:
        salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = kdf.derive(password.encode())
    return base64.b64encode(salt + key).decode()

def verify_password(stored_hash, password):
    decoded = base64.b64decode(stored_hash)
    salt = decoded[:16]
    key = decoded[16:]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    new_key = kdf.derive(password.encode())
    return key == new_key

def load_users():
    if os.path.exists(USER_FILE):
        with open(USER_FILE, 'r') as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(USER_FILE, 'w') as f:
        json.dump(users, f, indent=4)

def register(username, password, security_question, security_answer):
    users = load_users()
    if username in users:
        return False, "User already exists"
    users[username] = {
        'password': hash_password(password),
        'security_question': security_question,
        'security_answer': hash_password(security_answer.lower().strip())
    }
    save_users(users)
    return True, "Registration successful"

def login(username, password):
    users = load_users()
    if username not in users:
        return False, "User not found"
    if verify_password(users[username]['password'], password):
        return True, "Login successful"
    return False, "Invalid password"

def get_security_question(username):
    users = load_users()
    if username in users:
        return users[username]['security_question']
    return None

def reset_password(username, security_answer, new_password):
    users = load_users()
    if username not in users:
        return False, "User not found"
    if verify_password(users[username]['security_answer'], security_answer.lower().strip()):
        users[username]['password'] = hash_password(new_password)
        save_users(users)
        return True, "Password reset successful"
    return False, "Incorrect security answer"
