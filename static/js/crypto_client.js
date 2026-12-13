/**
 * static/js/crypto_client.js
 * ============================================================
 * Zero-Knowledge Client-Side Cryptography & IndexedDB Key Vault
 *
 * Implements:
 *   - RSA-2048 keypair generation on the user's device (Web Crypto API)
 *   - Secure device-local private key storage in IndexedDB (non-extractable CryptoKeys)
 *   - Optional local .pem export/import (never uploaded to server)
 *   - AES-256-GCM file encryption & decryption with AAD (owner:filename)
 *   - RSA-OAEP (SHA-256) AES key wrapping & unwrapping per recipient
 *   - RSA-PSS (SHA-256) digital signing & signature verification
 */

(function (global) {
    'use strict';

    const DB_NAME = 'SecureResearchVault';
    const DB_VERSION = 1;
    const STORE_NAME = 'user_keys';
    const encoder = new TextEncoder();

    // ── Base64 & PEM Helpers ──────────────────────────────────────────────────
    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        return btoa(binary);
    }

    function base64ToArrayBuffer(b64) {
        const binary = atob(b64.trim());
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function toPem(buffer, label) {
        const b64 = arrayBufferToBase64(buffer);
        const lines = b64.match(/.{1,64}/g) || [];
        return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
    }

    function pemToArrayBuffer(pem) {
        const clean = pem
            .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
            .replace(/-----END [A-Z0-9 ]+-----/g, '')
            .replace(/\s+/g, '');
        return base64ToArrayBuffer(clean);
    }

    function sanitizeFilename(name) {
        let safe = (name || 'dataset_file')
            .trim()
            .replace(/\s+/g, '_')
            .replace(/[^a-zA-Z0-9._-]/g, '')
            .replace(/^\.+/, '');
        return safe || 'dataset_file';
    }

    async function computePublicKeyFingerprint(publicKeyPem) {
        const spki = pemToArrayBuffer(publicKeyPem);
        const digest = await window.crypto.subtle.digest('SHA-256', spki);
        const hex = Array.from(new Uint8Array(digest))
            .slice(0, 12)
            .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
            .join(':');
        return hex;
    }

    // ── IndexedDB Vault ───────────────────────────────────────────────────────
    function openVaultDB() {
        return new Promise((resolve, reject) => {
            if (!window.indexedDB) {
                reject(new Error('IndexedDB is not supported in this browser.'));
                return;
            }
            const req = window.indexedDB.open(DB_NAME, DB_VERSION);
            req.onupgradeneeded = () => {
                const db = req.result;
                if (!db.objectStoreNames.contains(STORE_NAME)) {
                    db.createObjectStore(STORE_NAME, { keyPath: 'username' });
                }
            };
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error || new Error('Failed to open key vault'));
        });
    }

    async function saveKeysToVault(username, record) {
        const db = await openVaultDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(STORE_NAME, 'readwrite');
            tx.objectStore(STORE_NAME).put({ username, ...record });
            tx.oncomplete = () => resolve(true);
            tx.onerror = () => reject(tx.error || new Error('Failed to store key in device vault'));
        });
    }

    async function getKeysFromVault(username) {
        if (!username) return null;
        const db = await openVaultDB();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(STORE_NAME, 'readonly');
            const req = tx.objectStore(STORE_NAME).get(username);
            req.onsuccess = () => resolve(req.result || null);
            req.onerror = () => reject(req.error);
        });
    }

    async function hasDeviceKey(username) {
        try {
            const rec = await getKeysFromVault(username);
            return Boolean(rec && rec.oaepPrivateKey && rec.pssPrivateKey);
        } catch {
            return false;
        }
    }

    // ── Key Generation & Import (Strictly Device-Side) ────────────────────────
    async function importPrivateKeyHandlesFromPkcs8(pkcs8Buffer) {
        const oaepPrivateKey = await window.crypto.subtle.importKey(
            'pkcs8',
            pkcs8Buffer,
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false, // non-extractable inside browser crypto sandbox
            ['decrypt']
        );
        const pssPrivateKey = await window.crypto.subtle.importKey(
            'pkcs8',
            pkcs8Buffer,
            { name: 'RSA-PSS', hash: 'SHA-256' },
            false,
            ['sign']
        );
        return { oaepPrivateKey, pssPrivateKey };
    }

    async function generateAndStoreDeviceKeys(username) {
        if (!window.crypto || !window.crypto.subtle) {
            throw new Error('Web Crypto API is unavailable in this browser context.');
        }

        const keyPair = await window.crypto.subtle.generateKey(
            {
                name: 'RSA-OAEP',
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256',
            },
            true,
            ['encrypt', 'decrypt']
        );

        const spkiBuffer = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
        const pkcs8Buffer = await window.crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

        const publicKeyPem = toPem(spkiBuffer, 'PUBLIC KEY');
        const privateKeyPem = toPem(pkcs8Buffer, 'PRIVATE KEY');

        const { oaepPrivateKey, pssPrivateKey } = await importPrivateKeyHandlesFromPkcs8(pkcs8Buffer);

        await saveKeysToVault(username, {
            publicKeyPem,
            oaepPrivateKey,
            pssPrivateKey,
            createdAt: new Date().toISOString(),
        });

        // Hold backup PEM transiently in sessionStorage for register_success download ONLY
        try {
            sessionStorage.setItem(`srp_pending_backup_pem_${username}`, privateKeyPem);
        } catch (_) {}

        return { publicKeyPem, privateKeyPem };
    }

    async function importPrivateKeyPemToVault(username, pemText) {
        if (pemText.includes('RSA PRIVATE KEY')) {
            throw new Error('Please provide a PKCS#8 PEM key (-----BEGIN PRIVATE KEY-----).');
        }
        const pkcs8Buffer = pemToArrayBuffer(pemText);
        const { oaepPrivateKey, pssPrivateKey } = await importPrivateKeyHandlesFromPkcs8(pkcs8Buffer);
        await saveKeysToVault(username, {
            publicKeyPem: null,
            oaepPrivateKey,
            pssPrivateKey,
            importedAt: new Date().toISOString(),
        });
        return { oaepPrivateKey, pssPrivateKey };
    }

    // ── Public Key Importers ──────────────────────────────────────────────────
    async function importRecipientPublicKey(publicKeyPem) {
        const spki = pemToArrayBuffer(publicKeyPem);
        return window.crypto.subtle.importKey(
            'spki',
            spki,
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            false,
            ['encrypt']
        );
    }

    async function importSenderVerifyKey(publicKeyPem) {
        const spki = pemToArrayBuffer(publicKeyPem);
        return window.crypto.subtle.importKey(
            'spki',
            spki,
            { name: 'RSA-PSS', hash: 'SHA-256' },
            false,
            ['verify']
        );
    }

    // ── Encrypt + Wrap + Sign (Sender Device) ─────────────────────────────────
    async function encryptAndSignFiles({ owner, files, durations, recipients, localPrivateKeyPem = null, onProgress = null }) {
        let pssPrivateKey = null;
        if (localPrivateKeyPem) {
            const parsed = await importPrivateKeyHandlesFromPkcs8(pemToArrayBuffer(localPrivateKeyPem));
            pssPrivateKey = parsed.pssPrivateKey;
        } else {
            const vaultRec = await getKeysFromVault(owner);
            if (!vaultRec || !vaultRec.pssPrivateKey) {
                throw new Error('Device private key not found in IndexedDB vault. Import your .pem backup locally first.');
            }
            pssPrivateKey = vaultRec.pssPrivateKey;
        }

        if (!recipients || recipients.length === 0) {
            throw new Error('Select at least one authorized recipient.');
        }

        // Import every recipient's RSA public key
        const recipientPubKeys = {};
        for (const r of recipients) {
            if (!r.public_key) {
                throw new Error(`Missing RSA public key for recipient "${r.username}".`);
            }
            recipientPubKeys[r.username] = await importRecipientPublicKey(r.public_key);
        }

        const encryptedFiles = [];
        for (let i = 0; i < files.length; i++) {
            const file = files[i];
            const safeName = sanitizeFilename(file.name);
            const duration = parseInt(durations[i] || '10', 10);
            if (!duration || duration < 1) {
                throw new Error(`Duration for "${file.name}" must be at least 1 minute.`);
            }

            if (onProgress) onProgress(`Reading & signing ${safeName} (RSA-PSS)...`, i, files.length);
            const plainBuffer = await file.arrayBuffer();

            // 1. Sign plaintext with sender's private key (RSA-PSS SHA-256)
            const sigBuffer = await window.crypto.subtle.sign(
                { name: 'RSA-PSS', saltLength: 32 },
                pssPrivateKey,
                plainBuffer
            );

            // 2. Generate fresh 256-bit AES-GCM key + 96-bit nonce
            if (onProgress) onProgress(`Encrypting ${safeName} (AES-256-GCM)...`, i, files.length);
            const aesKey = await window.crypto.subtle.generateKey(
                { name: 'AES-GCM', length: 256 },
                true,
                ['encrypt', 'decrypt']
            );
            const nonce = window.crypto.getRandomValues(new Uint8Array(12));
            const aad = encoder.encode(`${owner}:${safeName}`);

            const cipherBuffer = await window.crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: nonce, additionalData: aad },
                aesKey,
                plainBuffer
            );

            // 3. Wrap AES key for each recipient using their RSA public key (RSA-OAEP)
            if (onProgress) onProgress(`Wrapping keys via RSA-OAEP for ${recipients.length} recipient(s)...`, i, files.length);
            const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);
            const recipientKeys = [];
            for (const r of recipients) {
                const wrappedBuf = await window.crypto.subtle.encrypt(
                    { name: 'RSA-OAEP' },
                    recipientPubKeys[r.username],
                    rawAesKey
                );
                recipientKeys.push({
                    recipient: r.username,
                    encrypted_aes_key: arrayBufferToBase64(wrappedBuf),
                });
            }

            encryptedFiles.push({
                filename: safeName,
                file_size: plainBuffer.byteLength,
                duration,
                nonce: arrayBufferToBase64(nonce.buffer),
                encrypted_content: arrayBufferToBase64(cipherBuffer),
                signature: arrayBufferToBase64(sigBuffer),
                recipient_keys: recipientKeys,
            });
        }

        return encryptedFiles;
    }

    // ── Unwrap + Decrypt + Verify (Receiver Device) ───────────────────────────
    async function decryptAndVerifyBundle({ bundle, receiverUsername, localPrivateKeyPem = null }) {
        let oaepPrivateKey = null;
        if (localPrivateKeyPem) {
            const parsed = await importPrivateKeyHandlesFromPkcs8(pemToArrayBuffer(localPrivateKeyPem));
            oaepPrivateKey = parsed.oaepPrivateKey;
        } else {
            const vaultRec = await getKeysFromVault(receiverUsername);
            if (!vaultRec || !vaultRec.oaepPrivateKey) {
                throw new Error('NO_DEVICE_KEY');
            }
            oaepPrivateKey = vaultRec.oaepPrivateKey;
        }

        // 1. Unwrap AES-256 key using receiver's RSA-OAEP private key
        let rawAesBuffer;
        try {
            rawAesBuffer = await window.crypto.subtle.decrypt(
                { name: 'RSA-OAEP' },
                oaepPrivateKey,
                base64ToArrayBuffer(bundle.encrypted_aes_key)
            );
        } catch (err) {
            throw new Error('RSA-OAEP key decryption failed. Ensure your device private key matches your registered public key.');
        }

        // 2. Decrypt file using AES-256-GCM (verifies AEAD auth tag + AAD)
        const aesKey = await window.crypto.subtle.importKey(
            'raw',
            rawAesBuffer,
            { name: 'AES-GCM' },
            false,
            ['decrypt']
        );

        let plainBuffer;
        try {
            const aad = encoder.encode(`${bundle.owner}:${bundle.filename}`);
            plainBuffer = await window.crypto.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv: base64ToArrayBuffer(bundle.nonce),
                    additionalData: aad,
                },
                aesKey,
                base64ToArrayBuffer(bundle.encrypted_content)
            );
        } catch (err) {
            throw new Error('TAMPER DETECTED: AES-256-GCM authentication tag verification failed! File or metadata was altered.');
        }

        // 3. Verify sender's RSA-PSS signature using sender's public key
        const senderVerifyKey = await importSenderVerifyKey(bundle.owner_public_key);
        const sigBuf = base64ToArrayBuffer(bundle.signature);

        let sigValid = await window.crypto.subtle.verify(
            { name: 'RSA-PSS', saltLength: 32 },
            senderVerifyKey,
            sigBuf,
            plainBuffer
        );

        // Fallback check for RSA-2048 PSS MAX_LENGTH (222) if signed via server/Python API
        if (!sigValid) {
            sigValid = await window.crypto.subtle.verify(
                { name: 'RSA-PSS', saltLength: 222 },
                senderVerifyKey,
                sigBuf,
                plainBuffer
            );
        }

        if (!sigValid) {
            throw new Error('TAMPER DETECTED: Sender RSA-PSS digital signature verification failed!');
        }

        return {
            plainBuffer,
            filename: bundle.filename,
            owner: bundle.owner,
            verified: true,
        };
    }

    global.SRPCrypto = {
        sanitizeFilename,
        computePublicKeyFingerprint,
        generateAndStoreDeviceKeys,
        importPrivateKeyPemToVault,
        hasDeviceKey,
        getKeysFromVault,
        encryptAndSignFiles,
        decryptAndVerifyBundle,
    };
})(window);
