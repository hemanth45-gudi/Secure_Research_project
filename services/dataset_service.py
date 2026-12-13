"""
services/dataset_service.py   Dataset Management Service
========================================================
Handles hybrid encryption (AES-256-GCM + RSA-OAEP), RSA-PSS
digital signatures, multi-recipient key wrapping, authorization,
tamper detection, and MongoDB storage for research datasets.
"""

import os
import datetime
import base64
from bson import ObjectId
from werkzeug.utils import secure_filename
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from core.db import datasets as ds_col, users as users_col
from core.exceptions import (
    BadRequestException,
    ForbiddenException,
    GoneException,
    NotFoundException,
    TamperDetectedException,
    UnauthorizedException,
)


class DatasetService:
    ENCRYPTION_ALG = 'AES-256-GCM'
    KEY_WRAP_ALG = 'RSA-OAEP-SHA256'
    SIGNATURE_ALG = 'RSA-PSS-SHA256'

    @staticmethod
    def _to_bytes(value) -> bytes:
        if isinstance(value, str):
            return value.encode('utf-8')
        return bytes(value)

    @staticmethod
    def _build_aad(owner: str, filename: str) -> bytes:
        """Bind ciphertext integrity to dataset owner and filename."""
        return f"{owner}:{filename}".encode('utf-8')

    @staticmethod
    def _load_and_verify_user_private_key(private_key_pem: bytes, user_doc: dict, role_label: str = "User"):
        """Load PEM private key and ensure it corresponds to the user's registered public key."""
        try:
            priv_key = serialization.load_pem_private_key(
                DatasetService._to_bytes(private_key_pem),
                password=None,
            )
        except Exception:
            raise UnauthorizedException(f"Invalid {role_label} private key format")

        registered_pub_pem = user_doc.get('public_key')
        if not registered_pub_pem:
            raise NotFoundException(f"{role_label} registered public key not found")

        try:
            registered_pub = serialization.load_pem_public_key(
                DatasetService._to_bytes(registered_pub_pem)
            )
            if priv_key.public_key().public_numbers() != registered_pub.public_numbers():
                raise UnauthorizedException(
                    f"Provided private key does not match {role_label}'s registered public key"
                )
        except UnauthorizedException:
            raise
        except Exception:
            raise UnauthorizedException(f"Unable to validate {role_label} key pair")

        return priv_key

    @staticmethod
    def sign_data(data_bytes: bytes, private_key_pem: bytes) -> str:
        private_key = serialization.load_pem_private_key(
            DatasetService._to_bytes(private_key_pem),
            password=None,
        )
        signature = private_key.sign(
            data_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode('utf-8')

    @staticmethod
    def verify_signature(data_bytes: bytes, signature_b64: str, public_key_pem: bytes) -> bool:
        try:
            public_key = serialization.load_pem_public_key(
                DatasetService._to_bytes(public_key_pem)
            )
            signature = base64.b64decode(signature_b64)
            public_key.verify(
                signature,
                data_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False

    @staticmethod
    def encrypt_file_aes_gcm(plaintext: bytes, aad: bytes = b'') -> tuple[bytes, bytes, bytes]:
        """Encrypt plaintext bytes using AES-256-GCM with a random 256-bit key and 96-bit nonce."""
        aes_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
        return aes_key, nonce, ciphertext

    @staticmethod
    def decrypt_file_aes_gcm(aes_key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b'') -> bytes:
        """Decrypt AES-256-GCM ciphertext and verify authentication tag."""
        return AESGCM(aes_key).decrypt(nonce, ciphertext, aad)

    @staticmethod
    def wrap_aes_key_rsa_oaep(aes_key: bytes, recipient_public_key_pem: bytes) -> str:
        """Encrypt symmetric AES key using recipient's RSA public key (RSA-OAEP SHA-256)."""
        public_key = serialization.load_pem_public_key(
            DatasetService._to_bytes(recipient_public_key_pem)
        )
        encrypted_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return base64.b64encode(encrypted_key).decode('utf-8')

    @staticmethod
    def unwrap_aes_key_rsa_oaep(encrypted_aes_key_b64: str, recipient_private_key) -> bytes:
        """Decrypt symmetric AES key using recipient's RSA private key (RSA-OAEP SHA-256)."""
        if isinstance(recipient_private_key, (bytes, str)):
            recipient_private_key = serialization.load_pem_private_key(
                DatasetService._to_bytes(recipient_private_key),
                password=None,
            )
        encrypted_key = base64.b64decode(encrypted_aes_key_b64)
        return recipient_private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def get_available_recipients(include_public_keys: bool = False) -> list[dict]:
        """Return registered Reviewers eligible to receive encrypted datasets."""
        reviewers = []
        for user in users_col().find(
            {'role': 'Reviewer', 'public_key': {'$exists': True}},
            {'username': 1, 'email': 1, 'role': 1, 'public_key': 1},
        ):
            item = {
                'username': user['username'],
                'email': user.get('email', ''),
                'role': user.get('role', 'Reviewer'),
            }
            if include_public_keys and user.get('public_key'):
                pub = user['public_key']
                item['public_key'] = pub.decode('utf-8') if isinstance(pub, bytes) else str(pub)
            reviewers.append(item)
        return reviewers

    @staticmethod
    def store_client_encrypted_dataset(owner: str, description: str, recipients: list[str], encrypted_files: list[dict]) -> dict:
        """
        Store a dataset already encrypted & signed client-side (zero-knowledge upload).
        Server never receives plaintext files, plaintext AES keys, or sender private keys.
        """
        sender_doc = users_col().find_one({'username': owner})
        if not sender_doc or not sender_doc.get('public_key'):
            raise NotFoundException(f"Sender {owner} or registered public key not found")

        clean_recipients = []
        seen = set()
        for r in (recipients or []):
            r_name = (r or '').strip()
            if r_name and r_name not in seen:
                seen.add(r_name)
                clean_recipients.append(r_name)

        if not clean_recipients:
            raise BadRequestException("At least one authorized recipient is required")

        for r_name in clean_recipients:
            r_doc = users_col().find_one({'username': r_name})
            if not r_doc or not r_doc.get('public_key'):
                raise NotFoundException(f"Recipient '{r_name}' not found or missing public key")

        if not encrypted_files:
            raise BadRequestException("At least one encrypted file is required")

        now = datetime.datetime.now()
        stored_files = []

        for item in encrypted_files:
            if 'aes_key' in item or 'fernet_key' in item:
                raise BadRequestException("Plaintext symmetric keys must never be uploaded")

            fn = secure_filename(str(item.get('filename', '')).strip())
            if not fn:
                raise BadRequestException("Invalid filename")

            try:
                duration = int(item.get('duration', 1))
            except (TypeError, ValueError):
                raise BadRequestException(f"Invalid duration for file '{fn}'")
            if duration < 1:
                raise BadRequestException("Duration must be at least 1 minute")

            try:
                file_size = int(item.get('file_size', 0))
            except (TypeError, ValueError):
                file_size = 0

            nonce_b64 = item.get('nonce', '')
            ct_b64 = item.get('encrypted_content', '')
            sig_b64 = item.get('signature', '')
            try:
                nonce_bytes = base64.b64decode(nonce_b64, validate=True)
                ct_bytes = base64.b64decode(ct_b64, validate=True)
                sig_bytes = base64.b64decode(sig_b64, validate=True)
            except Exception:
                raise BadRequestException(f"Invalid base64 cryptographic payload for '{fn}'")

            if len(nonce_bytes) != 12:
                raise BadRequestException(f"AES-256-GCM nonce must be 12 bytes for '{fn}'")
            if len(ct_bytes) < 16 or len(sig_bytes) == 0:
                raise BadRequestException(f"Invalid ciphertext or signature for '{fn}'")

            raw_rkeys = item.get('recipient_keys', [])
            rkey_map = {}
            for rk in raw_rkeys:
                r_user = str(rk.get('recipient', '')).strip()
                enc_key = str(rk.get('encrypted_aes_key', '')).strip()
                if r_user in seen and enc_key:
                    try:
                        base64.b64decode(enc_key, validate=True)
                    except Exception:
                        raise BadRequestException(f"Invalid wrapped key encoding for recipient '{r_user}'")
                    rkey_map[r_user] = enc_key

            missing = [r for r in clean_recipients if r not in rkey_map]
            if missing:
                raise BadRequestException(f"Missing RSA-OAEP wrapped keys for recipients: {', '.join(missing)}")

            stored_files.append({
                'filename': fn,
                'file_size': file_size,
                'encryption_alg': DatasetService.ENCRYPTION_ALG,
                'key_wrap_alg': DatasetService.KEY_WRAP_ALG,
                'signature_alg': DatasetService.SIGNATURE_ALG,
                'nonce': nonce_b64,
                'encrypted_content': ct_b64,
                'signature': sig_b64,
                'recipient_keys': [
                    {'recipient': r_name, 'encrypted_aes_key': rkey_map[r_name]}
                    for r_name in clean_recipients
                ],
                'expiry_time': now + datetime.timedelta(minutes=duration),
            })

        inserted = ds_col().insert_one({
            'owner': owner,
            'recipients': clean_recipients,
            'description': description,
            'files': stored_files,
            'upload_time': now,
            'e2ee_client_side': True,
        })

        return {
            'dataset_id': str(inserted.inserted_id),
            'count': len(stored_files),
            'recipients': clean_recipients,
        }

    @staticmethod
    def get_encrypted_bundle(dataset_id: str, filename: str, receiver_username: str) -> dict:
        """
        Return the encrypted payload, wrapped AES key for receiver_username,
        and sender's public key so the receiver can decrypt and verify locally
        without ever sending their private key to the server.
        """
        try:
            oid = ObjectId(dataset_id)
        except Exception:
            raise BadRequestException("Invalid dataset ID")

        ds = ds_col().find_one({'_id': oid})
        if not ds:
            raise NotFoundException("Dataset not found")

        if receiver_username not in ds.get('recipients', []):
            raise ForbiddenException("Access denied: you are not an authorized recipient for this dataset")

        file_doc = next((f for f in ds.get('files', []) if f.get('filename') == filename), None)
        if not file_doc:
            raise NotFoundException("File not found in dataset")

        expiry_time = file_doc.get('expiry_time')
        if expiry_time is None or datetime.datetime.now() >= expiry_time:
            raise GoneException("Access window for this file has expired")

        recipient_entry = next(
            (rk for rk in file_doc.get('recipient_keys', []) if rk.get('recipient') == receiver_username),
            None,
        )
        if not recipient_entry or not recipient_entry.get('encrypted_aes_key'):
            raise ForbiddenException("Access denied: no encrypted key available for your account")

        owner_doc = users_col().find_one({'username': ds['owner']})
        if not owner_doc or not owner_doc.get('public_key'):
            raise NotFoundException("Sender public key not found")

        owner_pub = owner_doc['public_key']
        owner_pub_pem = owner_pub.decode('utf-8') if isinstance(owner_pub, bytes) else str(owner_pub)

        return {
            'dataset_id': str(ds['_id']),
            'filename': file_doc['filename'],
            'file_size': file_doc.get('file_size', 0),
            'owner': ds['owner'],
            'owner_public_key': owner_pub_pem,
            'nonce': file_doc['nonce'],
            'encrypted_content': file_doc['encrypted_content'],
            'signature': file_doc['signature'],
            'encrypted_aes_key': recipient_entry['encrypted_aes_key'],
            'encryption_alg': file_doc.get('encryption_alg', DatasetService.ENCRYPTION_ALG),
            'key_wrap_alg': file_doc.get('key_wrap_alg', DatasetService.KEY_WRAP_ALG),
            'signature_alg': file_doc.get('signature_alg', DatasetService.SIGNATURE_ALG),
            'expiry_iso': expiry_time.isoformat(),
        }

    @staticmethod
    def upload_dataset(owner: str, description: str, private_key_pem: bytes, files, durations, recipients):
        """
        Encrypt files with AES-256-GCM, sign plaintext with sender's RSA-PSS private key,
        and wrap each file's AES key per authorized recipient using RSA-OAEP.
        Plaintext AES keys are never stored.
        """
        sender_doc = users_col().find_one({'username': owner})
        if not sender_doc:
            raise NotFoundException(f"Sender {owner} not found")

        # Validate sender's private key corresponds to their registered public key
        DatasetService._load_and_verify_user_private_key(
            private_key_pem, sender_doc, role_label="Sender"
        )

        # Normalize and validate recipients
        clean_recipients = []
        seen = set()
        for r in (recipients or []):
            r_name = (r or '').strip()
            if r_name and r_name not in seen:
                seen.add(r_name)
                clean_recipients.append(r_name)

        if not clean_recipients:
            raise BadRequestException("At least one authorized recipient is required")

        recipient_docs = {}
        for r_name in clean_recipients:
            r_doc = users_col().find_one({'username': r_name})
            if not r_doc or not r_doc.get('public_key'):
                raise NotFoundException(f"Recipient '{r_name}' not found or missing public key")
            recipient_docs[r_name] = r_doc

        uploaded_data = []
        now = datetime.datetime.now()

        for i, file in enumerate(files):
            if not file or not getattr(file, 'filename', ''):
                continue

            if durations and i < len(durations) and str(durations[i]).strip() != '':
                try:
                    duration = int(durations[i])
                except ValueError:
                    raise BadRequestException(f"Invalid duration for file '{file.filename}'")
            else:
                duration = 1

            if duration < 1:
                raise BadRequestException("Duration must be at least 1 minute")

            fb = file.read()
            fn = secure_filename(file.filename)
            if not fn:
                raise BadRequestException("Invalid filename")

            # 1. Digital Signature (RSA-PSS with sender's private key over plaintext)
            signature = DatasetService.sign_data(fb, private_key_pem)

            # 2. Symmetric Encryption (AES-256-GCM with fresh 256-bit key & 96-bit nonce)
            aad = DatasetService._build_aad(owner, fn)
            aes_key, nonce, encrypted_content = DatasetService.encrypt_file_aes_gcm(fb, aad=aad)

            # 3. Asymmetric Key Wrapping (RSA-OAEP using each recipient's public key)
            recipient_keys = []
            for r_name in clean_recipients:
                wrapped_key = DatasetService.wrap_aes_key_rsa_oaep(
                    aes_key,
                    recipient_docs[r_name]['public_key'],
                )
                recipient_keys.append({
                    'recipient': r_name,
                    'encrypted_aes_key': wrapped_key,
                })

            # Discard plaintext AES key immediately; never persist it
            del aes_key

            uploaded_data.append({
                'filename': fn,
                'file_size': len(fb),
                'encryption_alg': DatasetService.ENCRYPTION_ALG,
                'key_wrap_alg': DatasetService.KEY_WRAP_ALG,
                'signature_alg': DatasetService.SIGNATURE_ALG,
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'encrypted_content': base64.b64encode(encrypted_content).decode('utf-8'),
                'signature': signature,
                'recipient_keys': recipient_keys,
                'expiry_time': now + datetime.timedelta(minutes=duration),
            })

        if not uploaded_data:
            raise BadRequestException("At least one valid file is required")

        inserted = ds_col().insert_one({
            'owner': owner,
            'recipients': clean_recipients,
            'description': description,
            'files': uploaded_data,
            'upload_time': now,
        })

        return {
            'dataset_id': str(inserted.inserted_id),
            'count': len(uploaded_data),
            'recipients': clean_recipients,
        }

    @staticmethod
    def get_datasets_for_user(username: str, role: str) -> list[dict]:
        """
        Return dataset metadata visible to the given user & role.
        Never decrypts files or exposes wrapped/plaintext keys.
        """
        if role == 'Admin':
            query = {}
        elif role == 'Researcher':
            query = {'owner': username}
        else:
            query = {'recipients': username}

        results = []
        now = datetime.datetime.now()

        for ds in ds_col().find(query):
            owner_doc = users_col().find_one({'username': ds['owner']})
            if not owner_doc:
                continue

            ds_recipients = ds.get('recipients', [])
            is_recipient = username in ds_recipients
            all_files = []

            for f in ds.get('files', []):
                expiry_time = f.get('expiry_time')
                is_expired = (expiry_time is None) or (now >= expiry_time)
                has_key_for_user = any(
                    rk.get('recipient') == username for rk in f.get('recipient_keys', [])
                )

                all_files.append({
                    'filename': f['filename'],
                    'file_size': f.get('file_size', 0),
                    'expiry': expiry_time,
                    'expiry_iso': expiry_time.isoformat() if expiry_time else None,
                    'is_expired': is_expired,
                    'authorized': is_recipient and has_key_for_user,
                    'accessible': is_recipient and has_key_for_user and (not is_expired),
                    'encryption_alg': f.get('encryption_alg', DatasetService.ENCRYPTION_ALG),
                    'key_wrap_alg': f.get('key_wrap_alg', DatasetService.KEY_WRAP_ALG),
                    'signature_alg': f.get('signature_alg', DatasetService.SIGNATURE_ALG),
                })

            upload_time = ds.get('upload_time')
            results.append({
                'id': str(ds['_id']),
                'owner': ds['owner'],
                'owner_role': owner_doc.get('role', 'Researcher'),
                'recipients': ds_recipients,
                'description': ds.get('description', ''),
                'upload_time': upload_time,
                'upload_time_iso': upload_time.isoformat() if upload_time else None,
                'files': all_files,
            })

        return results

    @staticmethod
    def decrypt_and_verify_file(
        dataset_id: str,
        filename: str,
        receiver_username: str,
        receiver_private_key_pem: bytes,
    ) -> dict:
        """
        Receiver-side secure retrieval:
          1. Authorization check (receiver must be an explicit recipient)
          2. Expiry check (file must still be within its access window)
          3. Receiver private key validation against registered public key
          4. RSA-OAEP unwrap of the file's AES-256 key
          5. AES-256-GCM decryption + AEAD tag & AAD verification (tamper detection)
          6. RSA-PSS signature verification using sender's public key
        """
        try:
            oid = ObjectId(dataset_id)
        except Exception:
            raise BadRequestException("Invalid dataset ID")

        ds = ds_col().find_one({'_id': oid})
        if not ds:
            raise NotFoundException("Dataset not found")

        if receiver_username not in ds.get('recipients', []):
            raise ForbiddenException("Access denied: you are not an authorized recipient for this dataset")

        file_doc = next((f for f in ds.get('files', []) if f.get('filename') == filename), None)
        if not file_doc:
            raise NotFoundException("File not found in dataset")

        expiry_time = file_doc.get('expiry_time')
        now = datetime.datetime.now()
        if expiry_time is None or now >= expiry_time:
            raise GoneException("Access window for this file has expired")

        recipient_entry = next(
            (rk for rk in file_doc.get('recipient_keys', []) if rk.get('recipient') == receiver_username),
            None,
        )
        if not recipient_entry or not recipient_entry.get('encrypted_aes_key'):
            raise ForbiddenException("Access denied: no encrypted key available for your account")

        receiver_doc = users_col().find_one({'username': receiver_username})
        if not receiver_doc:
            raise NotFoundException(f"Recipient {receiver_username} not found")

        # Validate receiver's private key matches their registered public key
        receiver_priv = DatasetService._load_and_verify_user_private_key(
            receiver_private_key_pem, receiver_doc, role_label="Receiver"
        )

        # Unwrap AES-256 key using receiver's private key (RSA-OAEP)
        try:
            aes_key = DatasetService.unwrap_aes_key_rsa_oaep(
                recipient_entry['encrypted_aes_key'],
                receiver_priv,
            )
        except Exception:
            raise UnauthorizedException(
                "Failed to decrypt AES key with your private key",
                code='KEY_DECRYPTION_FAILED',
            )

        # Decrypt file payload and verify AES-256-GCM tag + AAD
        try:
            nonce = base64.b64decode(file_doc['nonce'])
            ciphertext = base64.b64decode(file_doc['encrypted_content'])
            aad = DatasetService._build_aad(ds['owner'], file_doc['filename'])
            plaintext = DatasetService.decrypt_file_aes_gcm(aes_key, nonce, ciphertext, aad=aad)
        except InvalidTag:
            raise TamperDetectedException(
                "Tampering detected: AES-256-GCM authentication failed",
                code='TAMPER_DETECTED',
            )
        except Exception:
            raise TamperDetectedException(
                "Tampering detected: encrypted payload or nonce is corrupted",
                code='TAMPER_DETECTED',
            )
        finally:
            del aes_key

        # Verify sender's RSA-PSS signature using sender's public key
        owner_doc = users_col().find_one({'username': ds['owner']})
        if not owner_doc or not owner_doc.get('public_key'):
            raise NotFoundException("Sender public key not found")

        sig_valid = DatasetService.verify_signature(
            plaintext,
            file_doc.get('signature', ''),
            owner_doc['public_key'],
        )
        if not sig_valid:
            raise TamperDetectedException(
                "Tampering detected: sender RSA-PSS digital signature verification failed",
                code='SIGNATURE_INVALID',
            )

        return {
            'dataset_id': str(ds['_id']),
            'filename': file_doc['filename'],
            'owner': ds['owner'],
            'plaintext': plaintext,
            'signature_valid': True,
            'aes_gcm_verified': True,
            'encryption_alg': file_doc.get('encryption_alg', DatasetService.ENCRYPTION_ALG),
            'key_wrap_alg': file_doc.get('key_wrap_alg', DatasetService.KEY_WRAP_ALG),
            'signature_alg': file_doc.get('signature_alg', DatasetService.SIGNATURE_ALG),
        }
