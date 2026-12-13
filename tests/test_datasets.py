import base64
import datetime
import json
from io import BytesIO
from unittest.mock import patch

from bson import ObjectId
from core.db import datasets as ds_col


def _register_and_login(client, username, email, role):
    reg_data = {
        "username": username,
        "email": email,
        "password": "Password123",
        "role": role,
    }
    reg_resp = client.post(
        '/api/v1/auth/register',
        data=json.dumps(reg_data),
        content_type='application/json',
    )
    assert reg_resp.status_code == 201, reg_resp.data
    priv_key = json.loads(reg_resp.data)['private_key']

    login_resp = client.post(
        '/api/v1/auth/login',
        data=json.dumps({"username": username, "password": "Password123"}),
        content_type='application/json',
    )
    assert login_resp.status_code == 200, login_resp.data
    token = json.loads(login_resp.data)['data']['access_token']
    return token, priv_key


def test_list_datasets_unauthorized(client):
    """Test listing datasets without authentication."""
    response = client.get('/api/v1/datasets/', headers={'Accept': 'application/json'})
    assert response.status_code == 401
    data = json.loads(response.data)
    assert data['success'] is False
    assert 'message' in data


def test_list_datasets_authorized(client):
    """Test listing datasets with a Reviewer role."""
    token, _ = _register_and_login(client, "reviewer1", "rev@example.com", "Reviewer")

    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': 'application/json',
    }
    response = client.get('/api/v1/datasets/', headers=headers)
    assert response.status_code == 200
    data = json.loads(response.data)
    assert data['success'] is True
    assert 'datasets' in data['data']


def test_upload_dataset_validation(client):
    """Test dataset upload validation."""
    token, priv_key = _register_and_login(client, "res1", "res@example.com", "Researcher")
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': 'application/json',
    }

    # Missing everything
    response = client.post('/api/v1/datasets/upload', headers=headers, data={})
    assert response.status_code == 400
    data = json.loads(response.data)
    assert 'Missing' in data['message']

    # Missing files and private key
    response = client.post(
        '/api/v1/datasets/upload',
        headers=headers,
        data={'description': 'Test'},
    )
    assert response.status_code == 400

    # Missing recipients
    response = client.post(
        '/api/v1/datasets/upload',
        headers=headers,
        data={
            'description': 'Test',
            'private_key': (BytesIO(priv_key.encode('utf-8')), 'res1_private_key.pem'),
            'files[]': (BytesIO(b'hello'), 'sample.txt'),
            'durations[]': '10',
        },
        content_type='multipart/form-data',
    )
    assert response.status_code == 400
    assert 'recipient' in json.loads(response.data)['message'].lower()


def test_full_hybrid_encryption_multi_recipient_workflow(client):
    """
    End-to-end test:
      - Sender encrypts with AES-256-GCM, wraps AES key per recipient via RSA-OAEP,
        and signs plaintext via RSA-PSS.
      - Plaintext AES key is never stored in MongoDB.
      - Multiple authorized recipients decrypt & verify using their own private keys.
      - Unauthorized recipient is blocked (403) and cannot see the dataset.
      - Wrong private keys are rejected (401).
    """
    sender_token, sender_priv = _register_and_login(client, "alice_res", "alice@example.com", "Researcher")
    rev1_token, rev1_priv = _register_and_login(client, "bob_rev", "bob@example.com", "Reviewer")
    rev2_token, rev2_priv = _register_and_login(client, "carol_rev", "carol@example.com", "Reviewer")
    unauth_token, unauth_priv = _register_and_login(client, "dave_rev", "dave@example.com", "Reviewer")

    plaintext_payload = b"patient_id,biomarker_score\nP001,98.42\nP002,71.15\n"

    # Sender uploads dataset for bob_rev and carol_rev
    upload_resp = client.post(
        '/api/v1/datasets/upload',
        headers={'Authorization': f'Bearer {sender_token}', 'Accept': 'application/json'},
        data={
            'description': 'Genomics Study #1',
            'private_key': (BytesIO(sender_priv.encode('utf-8')), 'alice.pem'),
            'recipients[]': ['bob_rev', 'carol_rev'],
            'files[]': (BytesIO(plaintext_payload), 'genomics.csv'),
            'durations[]': '30',
        },
        content_type='multipart/form-data',
    )
    assert upload_resp.status_code == 201, upload_resp.data
    up_json = json.loads(upload_resp.data)
    assert up_json['success'] is True
    dataset_id = up_json['data']['dataset_id']
    assert up_json['data']['recipients'] == ['bob_rev', 'carol_rev']

    # Inspect MongoDB document: verify AES-256-GCM + RSA-OAEP + RSA-PSS & NO plaintext AES key
    stored_ds = ds_col().find_one({'_id': ObjectId(dataset_id)})
    assert stored_ds is not None
    stored_file = stored_ds['files'][0]
    assert 'aes_key' not in stored_file
    assert 'fernet_key' not in stored_file
    assert stored_file['encryption_alg'] == 'AES-256-GCM'
    assert stored_file['key_wrap_alg'] == 'RSA-OAEP-SHA256'
    assert stored_file['signature_alg'] == 'RSA-PSS-SHA256'
    assert len(base64.b64decode(stored_file['nonce'])) == 12
    assert base64.b64decode(stored_file['encrypted_content']) != plaintext_payload
    assert len(stored_file['recipient_keys']) == 2
    key_map = {rk['recipient']: rk['encrypted_aes_key'] for rk in stored_file['recipient_keys']}
    assert set(key_map.keys()) == {'bob_rev', 'carol_rev'}
    assert key_map['bob_rev'] != key_map['carol_rev']

    # Authorized recipients see metadata (without plaintext download_data)
    list_bob = client.get(
        '/api/v1/datasets/',
        headers={'Authorization': f'Bearer {rev1_token}', 'Accept': 'application/json'},
    )
    assert list_bob.status_code == 200
    bob_datasets = json.loads(list_bob.data)['data']['datasets']
    assert len(bob_datasets) == 1
    assert 'download_data' not in bob_datasets[0]['files'][0]
    assert bob_datasets[0]['files'][0]['accessible'] is True

    # Unauthorized reviewer dave_rev sees 0 datasets
    list_dave = client.get(
        '/api/v1/datasets/',
        headers={'Authorization': f'Bearer {unauth_token}', 'Accept': 'application/json'},
    )
    assert list_dave.status_code == 200
    assert json.loads(list_dave.data)['data']['datasets'] == []

    # bob_rev decrypts & verifies using bob_rev's private key (JSON response)
    dl_bob = client.post(
        f'/api/v1/datasets/{dataset_id}/download/genomics.csv',
        headers={'Authorization': f'Bearer {rev1_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(rev1_priv.encode('utf-8')), 'bob.pem')},
        content_type='multipart/form-data',
    )
    assert dl_bob.status_code == 200, dl_bob.data
    bob_data = json.loads(dl_bob.data)['data']
    assert bob_data['signature_valid'] is True
    assert bob_data['aes_gcm_verified'] is True
    assert base64.b64decode(bob_data['content_base64']) == plaintext_payload

    # carol_rev decrypts & verifies using carol_rev's private key (raw binary download)
    dl_carol = client.post(
        f'/api/v1/datasets/{dataset_id}/download/genomics.csv?raw=1',
        headers={'Authorization': f'Bearer {rev2_token}'},
        data={'private_key': (BytesIO(rev2_priv.encode('utf-8')), 'carol.pem')},
        content_type='multipart/form-data',
    )
    assert dl_carol.status_code == 200
    assert dl_carol.data == plaintext_payload

    # Unauthorized dave_rev cannot download even with his own valid private key -> 403
    dl_dave = client.post(
        f'/api/v1/datasets/{dataset_id}/download/genomics.csv',
        headers={'Authorization': f'Bearer {unauth_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(unauth_priv.encode('utf-8')), 'dave.pem')},
        content_type='multipart/form-data',
    )
    assert dl_dave.status_code == 403

    # bob_rev attempting to use carol_rev's private key is rejected -> 401
    dl_wrong_key = client.post(
        f'/api/v1/datasets/{dataset_id}/download/genomics.csv',
        headers={'Authorization': f'Bearer {rev1_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(rev2_priv.encode('utf-8')), 'carol.pem')},
        content_type='multipart/form-data',
    )
    assert dl_wrong_key.status_code == 401


def test_tamper_detection_and_expiration(client):
    """Verify AES-256-GCM ciphertext/nonce tampering, RSA-PSS signature tampering, and expiry enforcement."""
    sender_token, sender_priv = _register_and_login(client, "sender_t", "sendert@example.com", "Researcher")
    rev_token, rev_priv = _register_and_login(client, "rev_t", "revt@example.com", "Reviewer")

    # Sender uploading with reviewer's private key must be rejected
    bad_upload = client.post(
        '/api/v1/datasets/upload',
        headers={'Authorization': f'Bearer {sender_token}', 'Accept': 'application/json'},
        data={
            'description': 'Spoofed key attempt',
            'private_key': (BytesIO(rev_priv.encode('utf-8')), 'rev.pem'),
            'recipients[]': ['rev_t'],
            'files[]': (BytesIO(b'secret'), 'data.txt'),
            'durations[]': '15',
        },
        content_type='multipart/form-data',
    )
    assert bad_upload.status_code == 401

    # Valid upload
    up_resp = client.post(
        '/api/v1/datasets/upload',
        headers={'Authorization': f'Bearer {sender_token}', 'Accept': 'application/json'},
        data={
            'description': 'Tamper Test Batch',
            'private_key': (BytesIO(sender_priv.encode('utf-8')), 'sender.pem'),
            'recipients[]': ['rev_t'],
            'files[]': (BytesIO(b'critical research data'), 'data.txt'),
            'durations[]': '15',
        },
        content_type='multipart/form-data',
    )
    assert up_resp.status_code == 201
    dataset_id = json.loads(up_resp.data)['data']['dataset_id']
    oid = ObjectId(dataset_id)

    # 1. Tamper with RSA-PSS signature
    original_ds = ds_col().find_one({'_id': oid})
    orig_sig = original_ds['files'][0]['signature']
    tampered_sig_bytes = bytearray(base64.b64decode(orig_sig))
    tampered_sig_bytes[0] ^= 0xFF
    ds_col().update_one(
        {'_id': oid},
        {'$set': {'files.0.signature': base64.b64encode(bytes(tampered_sig_bytes)).decode('utf-8')}},
    )

    resp_sig = client.post(
        f'/api/v1/datasets/{dataset_id}/download/data.txt',
        headers={'Authorization': f'Bearer {rev_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(rev_priv.encode('utf-8')), 'rev.pem')},
        content_type='multipart/form-data',
    )
    assert resp_sig.status_code == 422
    assert json.loads(resp_sig.data)['code'] == 'SIGNATURE_INVALID'

    # Restore signature, then tamper with AES-256-GCM ciphertext
    ds_col().update_one({'_id': oid}, {'$set': {'files.0.signature': orig_sig}})
    orig_ct = base64.b64decode(original_ds['files'][0]['encrypted_content'])
    tampered_ct = bytearray(orig_ct)
    tampered_ct[0] ^= 0xFF
    ds_col().update_one(
        {'_id': oid},
        {'$set': {'files.0.encrypted_content': base64.b64encode(bytes(tampered_ct)).decode('utf-8')}},
    )

    resp_ct = client.post(
        f'/api/v1/datasets/{dataset_id}/download/data.txt',
        headers={'Authorization': f'Bearer {rev_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(rev_priv.encode('utf-8')), 'rev.pem')},
        content_type='multipart/form-data',
    )
    assert resp_ct.status_code == 422
    assert json.loads(resp_ct.data)['code'] == 'TAMPER_DETECTED'

    # Restore ciphertext, then expire the file
    ds_col().update_one(
        {'_id': oid},
        {'$set': {
            'files.0.encrypted_content': original_ds['files'][0]['encrypted_content'],
            'files.0.expiry_time': datetime.datetime.now() - datetime.timedelta(minutes=5),
        }},
    )
    resp_exp = client.post(
        f'/api/v1/datasets/{dataset_id}/download/data.txt',
        headers={'Authorization': f'Bearer {rev_token}', 'Accept': 'application/json'},
        data={'private_key': (BytesIO(rev_priv.encode('utf-8')), 'rev.pem')},
        content_type='multipart/form-data',
    )
    assert resp_exp.status_code == 410
    assert json.loads(resp_exp.data)['code'] == 'FILE_EXPIRED'


def test_browser_otp_upload_and_receiver_decrypt_workflow(client):
    """Verify preserved OTP registration, JWT login cookie, /upload UI, /view_datasets, and /datasets/<id>/download/<filename>."""
    # Register Researcher via browser OTP flow
    with patch('core.email.send_otp_email', return_value=True):
        r = client.post('/register', data={
            'username': 'ui_researcher',
            'email': 'ui_res@example.com',
            'password': 'Password123',
            'role': 'Researcher',
        })
        assert r.status_code == 302
        with client.session_transaction() as sess:
            otp = sess['otp']
        v = client.post('/verify_email', data={'otp': otp})
        assert v.status_code == 200
        # Extract generated private key from hidden textarea in register_success.html
        html = v.data.decode('utf-8')
        res_priv = html.split('<textarea id="keyContent" style="display:none;">')[1].split('</textarea>')[0]

        # Register Reviewer via browser OTP flow
        r2 = client.post('/register', data={
            'username': 'ui_reviewer',
            'email': 'ui_rev@example.com',
            'password': 'Password123',
            'role': 'Reviewer',
        })
        assert r2.status_code == 302
        with client.session_transaction() as sess:
            otp2 = sess['otp']
        v2 = client.post('/verify_email', data={'otp': otp2})
        assert v2.status_code == 200
        html2 = v2.data.decode('utf-8')
        rev_priv = html2.split('<textarea id="keyContent" style="display:none;">')[1].split('</textarea>')[0]

    # Login as Researcher via browser POST /login (sets HttpOnly srp_access_token cookie)
    login_res = client.post('/login', data={'username': 'ui_researcher', 'password': 'Password123'})
    assert login_res.status_code == 302

    # GET /upload renders recipient selection
    up_page = client.get('/upload')
    assert up_page.status_code == 200
    assert b'ui_reviewer' in up_page.data

    # POST /upload encrypts for ui_reviewer
    payload = b'UI end-to-end encrypted research dataset'
    up_post = client.post(
        '/upload',
        data={
            'description': 'UI Batch',
            'recipients[]': ['ui_reviewer'],
            'private_key': (BytesIO(res_priv.encode('utf-8')), 'res.pem'),
            'files[]': (BytesIO(payload), 'ui_data.txt'),
            'durations[]': '20',
        },
        content_type='multipart/form-data',
    )
    assert up_post.status_code == 200
    assert b'Batch Encrypted &amp; Uploaded!' in up_post.data

    # Login as Reviewer
    login_rev = client.post('/login', data={'username': 'ui_reviewer', 'password': 'Password123'})
    assert login_rev.status_code == 302

    view_page = client.get('/view_datasets')
    assert view_page.status_code == 200
    assert b'ui_data.txt' in view_page.data
    assert b'AES-256-GCM' in view_page.data
    assert payload not in view_page.data  # Plaintext never exposed in HTML!

    ds_doc = ds_col().find_one({'owner': 'ui_researcher'})
    ds_id = str(ds_doc['_id'])

    # Reviewer decrypts & downloads via browser route
    dl_resp = client.post(
        f'/datasets/{ds_id}/download/ui_data.txt',
        data={'private_key': (BytesIO(rev_priv.encode('utf-8')), 'rev.pem')},
        content_type='multipart/form-data',
    )
    assert dl_resp.status_code == 200
    assert dl_resp.data == payload


def _generate_client_rsa_pair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('utf-8')
    return priv, pub_pem


def test_zero_knowledge_device_key_e2ee_workflow(client):
    """
    Verify true device-side key generation & zero-knowledge E2EE workflow:
      - Clients generate RSA-2048 keys locally; server receives ONLY public_key.
      - Sender signs with RSA-PSS (salt_length=32), encrypts with AES-256-GCM,
        wraps AES key per recipient with RSA-OAEP, and uploads ciphertext JSON.
      - Plaintext AES keys or plaintext file bytes never touch the server.
      - Receivers fetch /bundle/<filename>, unwrap AES key, decrypt, and verify signature locally.
      - Unauthorized recipients receive 403; expired files receive 410.
    """
    import os
    import pytest
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    sender_priv, sender_pub_pem = _generate_client_rsa_pair()
    bob_priv, bob_pub_pem = _generate_client_rsa_pair()
    carol_priv, carol_pub_pem = _generate_client_rsa_pair()
    dave_priv, dave_pub_pem = _generate_client_rsa_pair()

    def register_device_user(username, email, role, pub_pem):
        reg = client.post(
            '/api/v1/auth/register',
            data=json.dumps({
                'username': username,
                'email': email,
                'password': 'Password123',
                'role': role,
                'public_key': pub_pem,
            }),
            content_type='application/json',
        )
        assert reg.status_code == 201, reg.data
        reg_json = json.loads(reg.data)
        assert reg_json['key_mode'] == 'device'
        assert 'private_key' not in reg_json

        login = client.post(
            '/api/v1/auth/login',
            data=json.dumps({'username': username, 'password': 'Password123'}),
            content_type='application/json',
        )
        assert login.status_code == 200
        return json.loads(login.data)['data']['access_token']

    sender_tok = register_device_user('zk_sender', 'zks@example.com', 'Researcher', sender_pub_pem)
    bob_tok = register_device_user('zk_bob', 'zkb@example.com', 'Reviewer', bob_pub_pem)
    carol_tok = register_device_user('zk_carol', 'zkc@example.com', 'Reviewer', carol_pub_pem)
    dave_tok = register_device_user('zk_dave', 'zkd@example.com', 'Reviewer', dave_pub_pem)

    # Sender fetches recipients & their public keys
    rec_resp = client.get(
        '/api/v1/datasets/recipients',
        headers={'Authorization': f'Bearer {sender_tok}', 'Accept': 'application/json'},
    )
    assert rec_resp.status_code == 200
    rec_list = json.loads(rec_resp.data)['data']['recipients']
    rec_pub_map = {r['username']: r['public_key'] for r in rec_list}
    assert 'zk_bob' in rec_pub_map and 'zk_carol' in rec_pub_map

    # Sender encrypts & signs locally
    plaintext = b'Confidential clinical dataset: zero-knowledge E2EE payload'
    filename = 'zk_clinical.csv'
    sig = sender_priv.sign(
        plaintext,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aad = f'zk_sender:{filename}'.encode('utf-8')
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)

    recipient_keys = []
    for uname in ['zk_bob', 'zk_carol']:
        pub_obj = serialization.load_pem_public_key(rec_pub_map[uname].encode('utf-8'))
        wrapped = pub_obj.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        recipient_keys.append({
            'recipient': uname,
            'encrypted_aes_key': base64.b64encode(wrapped).decode('utf-8'),
        })

    # Server rejects any upload that attempts to include a plaintext aes_key
    bad_up = client.post(
        '/api/v1/datasets/upload',
        headers={'Authorization': f'Bearer {sender_tok}', 'Accept': 'application/json'},
        data=json.dumps({
            'description': 'Bad payload',
            'recipients': ['zk_bob'],
            'files': [{
                'filename': filename,
                'file_size': len(plaintext),
                'duration': 15,
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'encrypted_content': base64.b64encode(ciphertext).decode('utf-8'),
                'signature': base64.b64encode(sig).decode('utf-8'),
                'aes_key': 'forbidden',
                'recipient_keys': recipient_keys,
            }],
        }),
        content_type='application/json',
    )
    assert bad_up.status_code == 400

    # Valid client-encrypted E2EE upload
    up = client.post(
        '/api/v1/datasets/upload',
        headers={'Authorization': f'Bearer {sender_tok}', 'Accept': 'application/json'},
        data=json.dumps({
            'description': 'Zero-Knowledge Study',
            'recipients': ['zk_bob', 'zk_carol'],
            'files': [{
                'filename': filename,
                'file_size': len(plaintext),
                'duration': 15,
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'encrypted_content': base64.b64encode(ciphertext).decode('utf-8'),
                'signature': base64.b64encode(sig).decode('utf-8'),
                'recipient_keys': recipient_keys,
            }],
        }),
        content_type='application/json',
    )
    assert up.status_code == 201, up.data
    dataset_id = json.loads(up.data)['data']['dataset_id']

    # Unauthorized reviewer gets 403 on bundle fetch
    unauth_bundle = client.get(
        f'/api/v1/datasets/{dataset_id}/bundle/{filename}',
        headers={'Authorization': f'Bearer {dave_tok}', 'Accept': 'application/json'},
    )
    assert unauth_bundle.status_code == 403

    # Both authorized recipients fetch bundle, decrypt AES key + file locally, and verify signature
    for tok, r_priv in [(bob_tok, bob_priv), (carol_tok, carol_priv)]:
        b_resp = client.get(
            f'/api/v1/datasets/{dataset_id}/bundle/{filename}',
            headers={'Authorization': f'Bearer {tok}', 'Accept': 'application/json'},
        )
        assert b_resp.status_code == 200, b_resp.data
        bundle = json.loads(b_resp.data)['data']

        unwrapped_aes = r_priv.decrypt(
            base64.b64decode(bundle['encrypted_aes_key']),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        decrypted = AESGCM(unwrapped_aes).decrypt(
            base64.b64decode(bundle['nonce']),
            base64.b64decode(bundle['encrypted_content']),
            f"{bundle['owner']}:{bundle['filename']}".encode('utf-8'),
        )
        assert decrypted == plaintext

        s_pub = serialization.load_pem_public_key(bundle['owner_public_key'].encode('utf-8'))
        s_pub.verify(
            base64.b64decode(bundle['signature']),
            decrypted,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO),
            hashes.SHA256(),
        )

        # Wrong private key cannot unwrap AES key
        with pytest.raises(ValueError):
            dave_priv.decrypt(
                base64.b64decode(bundle['encrypted_aes_key']),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

        # Tampered ciphertext fails AES-GCM authentication locally
        tampered_ct = bytearray(base64.b64decode(bundle['encrypted_content']))
        tampered_ct[0] ^= 0xFF
        with pytest.raises(InvalidTag):
            AESGCM(unwrapped_aes).decrypt(
                base64.b64decode(bundle['nonce']),
                bytes(tampered_ct),
                f"{bundle['owner']}:{bundle['filename']}".encode('utf-8'),
            )

    # Expired file returns 410 on bundle fetch
    ds_col().update_one(
        {'_id': ObjectId(dataset_id)},
        {'$set': {'files.0.expiry_time': datetime.datetime.now() - datetime.timedelta(minutes=2)}},
    )
    exp_resp = client.get(
        f'/api/v1/datasets/{dataset_id}/bundle/{filename}',
        headers={'Authorization': f'Bearer {bob_tok}', 'Accept': 'application/json'},
    )
    assert exp_resp.status_code == 410


def test_all_ui_pages_render_and_rbac(client):
    """Verify all SaaS UI pages render cleanly and preserve RBAC & device-key OTP registration."""
    assert client.get('/').status_code == 200
    assert client.get('/login').status_code == 200
    assert client.get('/register').status_code == 200

    # Browser OTP registration with client-generated public_key (no private key sent to server)
    _, admin_pub_pem = _generate_client_rsa_pair()
    with patch('core.email.send_otp_email', return_value=True):
        r = client.post('/register', data={
            'username': 'saas_admin',
            'email': 'saas_admin@example.com',
            'password': 'Password123',
            'role': 'Admin',
            'admin_key': 'AdminSecret123!',
            'public_key': admin_pub_pem,
        })
        assert r.status_code == 302
        with client.session_transaction() as sess:
            otp = sess['otp']
        v = client.post('/verify_email', data={'otp': otp})
        assert v.status_code == 200
        assert b'Zero-Knowledge Device Vault Active' in v.data

    # Login via API sets srp_access_token cookie for browser routes
    login_resp = client.post(
        '/api/v1/auth/login',
        data=json.dumps({'username': 'saas_admin', 'password': 'Password123'}),
        content_type='application/json',
    )
    assert login_resp.status_code == 200

    assert client.get('/dashboard').status_code == 200
    assert client.get('/manage_users').status_code == 200
    assert client.get('/logs').status_code == 200
    # Admin cannot access Researcher-only /upload or Reviewer-only /view_datasets (RBAC redirect)
    assert client.get('/upload').status_code == 302
    assert client.get('/view_datasets').status_code == 302


