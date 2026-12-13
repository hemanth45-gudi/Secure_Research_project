"""
api/v1/datasets_bp.py   Dataset REST API (v1)
========================================================
Mounted at /api/v1/datasets/
"""

import base64
import io
import json
from flask import Blueprint, request, jsonify, g, send_file
from auth import jwt_required, role_required
from services.dataset_service import DatasetService
from core.logging_config import log_audit_event

datasets_bp = Blueprint('datasets_v1', __name__)


def _parse_recipients() -> list[str]:
    """Extract recipient usernames from multipart form fields or JSON."""
    raw_list = request.form.getlist('recipients[]') or request.form.getlist('recipients')
    if raw_list:
        parsed = []
        for item in raw_list:
            item_s = item.strip()
            if not item_s:
                continue
            if item_s.startswith('['):
                try:
                    loaded = json.loads(item_s)
                    if isinstance(loaded, list):
                        parsed.extend(str(x).strip() for x in loaded if str(x).strip())
                        continue
                except Exception:
                    pass
            if ',' in item_s:
                parsed.extend(part.strip() for part in item_s.split(',') if part.strip())
            else:
                parsed.append(item_s)
        return parsed

    if request.is_json:
        body = request.get_json(silent=True) or {}
        rec = body.get('recipients', [])
        if isinstance(rec, list):
            return [str(x).strip() for x in rec if str(x).strip()]
    return []


def _extract_private_key_pem() -> bytes | None:
    """Extract PEM private key bytes from uploaded file, form field, or JSON body."""
    pk_file = request.files.get('private_key')
    if pk_file and pk_file.filename != '':
        return pk_file.read()
    pk_text = request.form.get('private_key')
    if pk_text:
        return pk_text.encode('utf-8')
    if request.is_json:
        body = request.get_json(silent=True) or {}
        if body.get('private_key'):
            return str(body['private_key']).encode('utf-8')
    return None


@datasets_bp.route('/', methods=['GET'])
@jwt_required
@role_required(['Reviewer', 'Admin'])
def list_datasets():
    """
    List authorized datasets metadata
    ---
    tags: [Datasets]
    security:
      - BearerAuth: []
    responses:
      200:
        description: List of authorized dataset metadata
    """
    datasets = DatasetService.get_datasets_for_user(g.current_user, g.current_role)
    return jsonify({
        'success': True,
        'data': {'datasets': datasets}
    }), 200


@datasets_bp.route('/recipients', methods=['GET'])
@jwt_required
@role_required(['Researcher', 'Admin'])
def list_recipients():
    """
    List registered Reviewer accounts and their RSA public keys
    ---
    tags: [Datasets]
    security:
      - BearerAuth: []
    responses:
      200:
        description: List of registered recipients
    """
    recipients = DatasetService.get_available_recipients(include_public_keys=True)
    return jsonify({
        'success': True,
        'data': {'recipients': recipients}
    }), 200


@datasets_bp.route('/upload', methods=['POST'])
@jwt_required
@role_required(['Researcher'])
def upload():
    """
    Upload dataset: supports zero-knowledge client-side encrypted JSON payload
    OR multipart form upload.
    ---
    tags: [Datasets]
    security:
      - BearerAuth: []
    responses:
      201:
        description: Dataset encrypted and uploaded successfully
      400:
        description: Missing or invalid input
    """
    if request.is_json:
        body = request.get_json(silent=True) or {}
        description = (body.get('description') or '').strip()
        recipients = _parse_recipients()
        encrypted_files = body.get('files', [])

        if not description or not encrypted_files:
            err_msg = 'Missing description or encrypted files'
            log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': err_msg})
            return jsonify({'success': False, 'message': err_msg, 'code': 'BAD_REQUEST'}), 400

        if not recipients:
            err_msg = 'Missing authorized recipients'
            log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': err_msg})
            return jsonify({'success': False, 'message': err_msg, 'code': 'BAD_REQUEST'}), 400

        try:
            result = DatasetService.store_client_encrypted_dataset(
                owner=g.current_user,
                description=description,
                recipients=recipients,
                encrypted_files=encrypted_files,
            )
            log_audit_event(
                'dataset_uploaded',
                user=g.current_user,
                details={
                    'dataset_id': result['dataset_id'],
                    'count': result['count'],
                    'recipients': result['recipients'],
                    'mode': 'e2ee_client',
                },
            )
            import datetime
            ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')
            receipt = base64.b64encode(f"{g.current_user}_UPLOAD_{ts}".encode()).decode()
            result['receipt'] = receipt
            return jsonify({
                'success': True,
                'message': f"{result['count']} file(s) encrypted & uploaded successfully",
                'data': result,
            }), 201
        except Exception as e:
            log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': str(e)})
            raise

    description = request.form.get('description')
    pk_pem = _extract_private_key_pem()
    files = request.files.getlist('files[]')
    durations = request.form.getlist('durations[]')
    recipients = _parse_recipients()

    if not description or not pk_pem or not files:
        err_msg = 'Missing description, files or private key'
        log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': err_msg})
        return jsonify({'success': False, 'message': err_msg, 'code': 'BAD_REQUEST'}), 400

    if not recipients:
        err_msg = 'Missing authorized recipients'
        log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': err_msg})
        return jsonify({'success': False, 'message': err_msg, 'code': 'BAD_REQUEST'}), 400

    try:
        result = DatasetService.upload_dataset(
            g.current_user,
            description,
            pk_pem,
            files,
            durations,
            recipients,
        )
        log_audit_event(
            'dataset_uploaded',
            user=g.current_user,
            details={'dataset_id': result['dataset_id'], 'count': result['count'], 'recipients': result['recipients']},
        )
        return jsonify({
            'success': True,
            'message': f"{result['count']} file(s) uploaded successfully",
            'data': result,
        }), 201
    except Exception as e:
        log_audit_event('dataset_upload_failed', user=g.current_user, status='failure', details={'error': str(e)})
        raise


@datasets_bp.route('/<dataset_id>/bundle/<filename>', methods=['GET'])
@jwt_required
@role_required(['Reviewer', 'Admin'])
def get_encrypted_bundle(dataset_id, filename):
    """
    Fetch encrypted file payload, recipient's RSA-OAEP wrapped AES key,
    and sender's public key for zero-knowledge client-side decryption & signature verification.
    ---
    tags: [Datasets]
    security:
      - BearerAuth: []
    """
    try:
        bundle = DatasetService.get_encrypted_bundle(
            dataset_id=dataset_id,
            filename=filename,
            receiver_username=g.current_user,
        )
        log_audit_event(
            'dataset_bundle_fetched',
            user=g.current_user,
            details={'dataset_id': dataset_id, 'filename': filename, 'owner': bundle['owner']},
        )
        return jsonify({'success': True, 'data': bundle}), 200
    except Exception as e:
        log_audit_event(
            'dataset_bundle_failed',
            user=g.current_user,
            status='failure',
            details={'dataset_id': dataset_id, 'filename': filename, 'error': str(e)},
        )
        raise


@datasets_bp.route('/<dataset_id>/download/<filename>', methods=['POST'])
@jwt_required
@role_required(['Reviewer', 'Admin'])
def download_dataset_file(dataset_id, filename):
    """
    Decrypt AES key (RSA-OAEP), decrypt file (AES-256-GCM), and verify sender signature (RSA-PSS)
    ---
    tags: [Datasets]
    security:
      - BearerAuth: []
    responses:
      200:
        description: Decrypted and verified file payload
      403:
        description: Not an authorized recipient
      410:
        description: File access expired
      422:
        description: Tampering or signature verification failure detected
    """
    pk_pem = _extract_private_key_pem()
    if not pk_pem:
        err_msg = 'Receiver private key is required for decryption'
        log_audit_event(
            'dataset_download_failed',
            user=g.current_user,
            status='failure',
            details={'dataset_id': dataset_id, 'filename': filename, 'error': err_msg},
        )
        return jsonify({'success': False, 'message': err_msg, 'code': 'BAD_REQUEST'}), 400

    try:
        result = DatasetService.decrypt_and_verify_file(
            dataset_id=dataset_id,
            filename=filename,
            receiver_username=g.current_user,
            receiver_private_key_pem=pk_pem,
        )
        log_audit_event(
            'dataset_downloaded',
            user=g.current_user,
            details={'dataset_id': dataset_id, 'filename': filename, 'owner': result['owner']},
        )

        if request.args.get('raw') == '1':
            return send_file(
                io.BytesIO(result['plaintext']),
                as_attachment=True,
                download_name=result['filename'],
                mimetype='application/octet-stream',
            )

        return jsonify({
            'success': True,
            'data': {
                'dataset_id': result['dataset_id'],
                'filename': result['filename'],
                'owner': result['owner'],
                'signature_valid': result['signature_valid'],
                'aes_gcm_verified': result['aes_gcm_verified'],
                'encryption_alg': result['encryption_alg'],
                'key_wrap_alg': result['key_wrap_alg'],
                'signature_alg': result['signature_alg'],
                'content_base64': base64.b64encode(result['plaintext']).decode('utf-8'),
            },
        }), 200
    except Exception as e:
        log_audit_event(
            'dataset_download_failed',
            user=g.current_user,
            status='failure',
            details={'dataset_id': dataset_id, 'filename': filename, 'error': str(e)},
        )
        raise


@datasets_bp.route('/<dataset_id>', methods=['DELETE'])
@jwt_required
@role_required(['Researcher', 'Admin'])
def delete_dataset(dataset_id):
    """
    Delete a dataset (Not fully implemented)
    """
    return jsonify({'success': False, 'message': 'Dataset deletion not fully implemented', 'code': 'NOT_IMPLEMENTED'}), 501
