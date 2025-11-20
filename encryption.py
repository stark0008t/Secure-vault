# ...existing code...
import os
import struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from datetime import datetime
import utils

# Encryption type constants
AES_CBC = 0
AES_GCM = 1
CHACHA20_POLY1305 = 2

MAGIC = b'SVAU'  # SecureVault
VERSION = 1

def derive_key(password: str, salt: bytes, kdf: str = 'pbkdf2', length: int = 64, iterations: int = 200000):
    """
    Derive key material of `length` bytes. Returns key_material.
    If argon2-cffi is available and kdf=='argon2', uses Argon2id.
    """
    password_bytes = password.encode()
    if kdf == 'argon2':
        try:
            from argon2.low_level import hash_secret_raw, Type
            return hash_secret_raw(secret=password_bytes, salt=salt, time_cost=2, memory_cost=65536, parallelism=1, hash_len=length, type=Type.ID)
        except Exception:
            # fallback to pbkdf2
            kdf = 'pbkdf2'

    kdf_obj = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
    )
    return kdf_obj.derive(password_bytes)


def _write_header(enc_type: int, compress: bool, salt: bytes, iv: bytes, tag: bytes = b''):
    # Header structure: MAGIC(4) | VERSION(1) | FLAGS(1) | SALT_LEN(1) | IV_LEN(1) | TAG_LEN(1) | salt | iv | tag
    flags = (enc_type << 1) | int(bool(compress))
    header = bytearray()
    header += MAGIC
    header += bytes([VERSION])
    header += bytes([flags])
    header += bytes([len(salt)])
    header += bytes([len(iv)])
    header += bytes([len(tag)])
    header += salt + iv + tag
    return bytes(header)


def _parse_header(data: bytes):
    if len(data) < 9:
        raise ValueError("Invalid header")
    if data[:4] != MAGIC:
        raise ValueError("Invalid file format")
    version = data[4]
    flags = data[5]
    salt_len = data[6]
    iv_len = data[7]
    tag_len = data[8]
    offset = 9
    salt = data[offset:offset + salt_len]; offset += salt_len
    iv = data[offset:offset + iv_len]; offset += iv_len
    tag = data[offset:offset + tag_len]; offset += tag_len
    rest = data[offset:]
    enc_type = flags >> 1
    compress = bool(flags & 1)
    return version, enc_type, compress, salt, iv, tag, rest


def encrypt_file(file_path, password, enc_type=AES_GCM, username=None, progress_callback=None, compress=False, kdf='pbkdf2'):
    """
    High-level encrypt. Streams for AES-GCM or AES-CBC.
    Produces an .enc file with header.
    """
    file_path = Path(file_path)
    out_path = file_path.with_suffix(file_path.suffix + '.enc')
    # read in streaming while encrypting
    salt = os.urandom(16)
    if enc_type == AES_GCM:
        key_material = derive_key(password, salt, kdf=kdf, length=32)
        aesgcm = AESGCM(key_material)
        iv = os.urandom(12)
        with open(file_path, 'rb') as f:
            plaintext = f.read()
        if compress:
            plaintext = utils.compress_data(plaintext)
        ciphertext = aesgcm.encrypt(iv, plaintext, None)
        header = _write_header(AES_GCM, compress, salt, iv, b'')  # tag baked-in by AESGCM
        with open(out_path, 'wb') as f:
            f.write(header + ciphertext)
        file_path.unlink()  # Delete original file after successful encryption
    elif enc_type == CHACHA20_POLY1305:
        key_material = derive_key(password, salt, kdf=kdf, length=32)
        nonce = os.urandom(12)
        aead = ChaCha20Poly1305(key_material)
        with open(file_path, 'rb') as f:
            plaintext = f.read()
        if compress:
            plaintext = utils.compress_data(plaintext)
        ciphertext = aead.encrypt(nonce, plaintext, None)
        header = _write_header(CHACHA20_POLY1305, compress, salt, nonce, b'')  # tag baked-in by API
        with open(out_path, 'wb') as f:
            f.write(header + ciphertext)
        file_path.unlink()  # Delete original file after successful encryption
    elif enc_type == AES_CBC:
        # Authenticated CBC: derive 64 bytes, split enc_key and mac_key
        key_material = derive_key(password, salt, kdf=kdf, length=64)
        enc_key = key_material[:32]
        mac_key = key_material[32:]
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        padder = padding.PKCS7(128).padder()
        if progress_callback: progress_callback(0)
        with open(file_path, 'rb') as fin:
            chunks = []
            total = file_path.stat().st_size
            processed = 0
            chunk_size = 1024 * 1024
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                processed += len(chunk)
                if progress_callback:
                    progress_callback(int(processed / total * 100))
                padded = padder.update(chunk)
                if padded:
                    chunks.append(encryptor.update(padded))
            padded_final = padder.finalize()
            chunks.append(encryptor.update(padded_final) + encryptor.finalize())
            ciphertext = b''.join(chunks)
            if compress:
                ciphertext = utils.compress_data(ciphertext)
            # compute HMAC over iv + ciphertext
            h = hmac.HMAC(mac_key, hashes.SHA256())
            h.update(iv + ciphertext)
            tag = h.finalize()
            header = _write_header(AES_CBC, compress, salt, iv, tag)
            with open(out_path, 'wb') as fout:
                fout.write(header + ciphertext)
            file_path.unlink()  # Delete original file after successful encryption
    else:
        raise ValueError("Unsupported encryption type")
    if username:
        log_encryption(username, file_path.name, "ENCRYPT")
    return str(out_path)


def decrypt_file(encrypted_file_path, password, username=None, progress_callback=None, kdf='pbkdf2'):
    data = Path(encrypted_file_path).read_bytes()
    version, enc_type, compress, salt, iv, tag, ciphertext = _parse_header(data)
    if enc_type == AES_GCM:
        key_material = derive_key(password, salt, kdf=kdf, length=32)
        aesgcm = AESGCM(key_material)
        plaintext = aesgcm.decrypt(iv, ciphertext, None)
        if compress:
            plaintext = utils.decompress_data(plaintext)
    elif enc_type == CHACHA20_POLY1305:
        key_material = derive_key(password, salt, kdf=kdf, length=32)
        aead = ChaCha20Poly1305(key_material)
        plaintext = aead.decrypt(iv, ciphertext, None)
        if compress:
            plaintext = utils.decompress_data(plaintext)
    elif enc_type == AES_CBC:
        key_material = derive_key(password, salt, kdf=kdf, length=64)
        enc_key = key_material[:32]
        mac_key = key_material[32:]
        # verify HMAC
        h = hmac.HMAC(mac_key, hashes.SHA256())
        h.update(iv + ciphertext)
        try:
            h.verify(tag)
        except Exception as e:
            raise ValueError("Integrity check failed") from e
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
        if compress:
            plaintext = utils.decompress_data(plaintext)
    else:
        raise ValueError("Unsupported encryption type")
    out_path = encrypted_file_path
    if out_path.endswith('.enc'):
        out_path = out_path[:-4]
    Path(out_path).write_bytes(plaintext)
    Path(encrypted_file_path).unlink()  # Delete encrypted file after successful decryption
    if username:
        log_encryption(username, Path(out_path).name, "DECRYPT")
    if progress_callback:
        progress_callback(100)
    return out_path


def log_encryption(username, file_name, action):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    log_file = log_dir / "securevault.log"
    entry = f"{timestamp} - {username} - {action} - {file_name}\n"
    # rotate if >5MB
    if log_file.exists() and log_file.stat().st_size > 5 * 1024 * 1024:
        log_file.rename(log_dir / f"securevault-{int(datetime.now().timestamp())}.log")
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(entry)
