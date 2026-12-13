"""
services/user_service.py   User Management Service
========================================================
Handles user registration, deletion, and searching.
"""

import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from core.db import users as users_col
from core.exceptions import BadRequestException, ConflictException, NotFoundException
from services.auth_service import AuthService

class UserService:
    @staticmethod
    def get_user_by_username(username):
        user = users_col().find_one({'username': username})
        if not user:
            raise NotFoundException(f"User {username} not found")
        return user

    @staticmethod
    def register_user(username, email, password, role, public_key=None):
        if users_col().find_one({'username': username}):
            raise ConflictException(f"Username {username} already exists")
        
        if users_col().find_one({'email': email}):
            raise ConflictException(f"Email {email} already exists")
        
        salt = AuthService.generate_salt()
        priv_key_str = None

        if public_key and str(public_key).strip():
            # Client generated keypair on user's device; server receives ONLY public key
            try:
                pub_bytes = public_key.encode('utf-8') if isinstance(public_key, str) else bytes(public_key)
                loaded_pub = serialization.load_pem_public_key(pub_bytes)
                if not isinstance(loaded_pub, rsa.RSAPublicKey):
                    raise BadRequestException("Public key must be an RSA key")
                pub_key = loaded_pub.public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            except BadRequestException:
                raise
            except Exception:
                raise BadRequestException("Invalid RSA public key PEM provided")
        else:
            priv_key, pub_key = AuthService.generate_rsa_keys()
            priv_key_str = priv_key.decode('utf-8')
        
        user_doc = {
            'username':   username,
            'email':      email,
            'hash':       AuthService.hash_password(password, salt),
            'salt':       salt,
            'role':       role,
            'public_key': pub_key,
            'key_mode':   'device' if priv_key_str is None else 'server_generated',
            'created_at': datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
        }
        users_col().insert_one(user_doc)
        return priv_key_str

    @staticmethod
    def delete_user(username):
        result = users_col().delete_one({'username': username})
        if result.deleted_count == 0:
            raise NotFoundException(f"User {username} not found")
        return True

    @staticmethod
    def get_all_users():
        return {u['username']: u for u in users_col().find()}
