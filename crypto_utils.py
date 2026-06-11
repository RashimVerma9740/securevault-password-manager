import os
from cryptography.fernet import Fernet


class EncryptionManager:

    def __init__(self, key_file_path):
        self.key_file_path = key_file_path
        self._cipher_suite = None

    def _ensure_key_exists(self):
        if not os.path.exists(self.key_file_path):

            os.makedirs(
                os.path.dirname(self.key_file_path),
                exist_ok=True
            )

            key = Fernet.generate_key()

            with open(self.key_file_path, "wb") as f:
                f.write(key)

    def _load_key(self):
        self._ensure_key_exists()

        with open(self.key_file_path, "rb") as f:
            return f.read()

    @property
    def cipher_suite(self):
        if self._cipher_suite is None:
            key = self._load_key()
            self._cipher_suite = Fernet(key)

        return self._cipher_suite

    def encrypt(self, plaintext):
        return self.cipher_suite.encrypt(
            plaintext.encode("utf-8")
        ).decode("utf-8")

    def decrypt(self, encrypted_text):
        return self.cipher_suite.decrypt(
            encrypted_text.encode("utf-8")
        ).decode("utf-8")


def get_encryption_manager(key_file_path):
    return EncryptionManager(key_file_path)