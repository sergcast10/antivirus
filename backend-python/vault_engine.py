import os
import json
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

class AIVaultEngine:
    """
    Motor de cifrado de contenedores binarios (AES-256-GCM).
    Permite empaquetar archivos reales en un solo bloque '.ai_vault' protegido.
    """
    MAGIC_HEADER = b"AI_VAULT" # Firma del archivo

    def __init__(self, vault_path, password):
        self.vault_path = vault_path
        self.password = password.encode()
        self.salt = b""
        self.key = None

    def _derive_key(self, salt=None):
        """Deriva una llave de 32 bytes usando PBKDF2."""
        if salt is None:
            salt = os.urandom(16)
        self.salt = salt
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.salt,
            iterations=100000,
        )
        self.key = kdf.derive(self.password)
        return self.key

    def create_vault(self):
        """Inicializa un nuevo contenedor vacío."""
        self._derive_key()
        aesgcm = AESGCM(self.key)
        nonce = os.urandom(12)
        
        # Estructura inicial: un JSON vacío de archivos
        empty_metadata = json.dumps({"files": [], "version": "1.0"}).encode()
        encrypted_metadata = aesgcm.encrypt(nonce, empty_metadata, self.MAGIC_HEADER)
        
        with open(self.vault_path, "wb") as f:
            f.write(self.MAGIC_HEADER)
            f.write(self.salt)
            f.write(nonce)
            f.write(encrypted_metadata)
        return True

    def open_vault(self):
        """Lee el índice del contenedor."""
        try:
            with open(self.vault_path, "rb") as f:
                header = f.read(len(self.MAGIC_HEADER))
                if header != self.MAGIC_HEADER:
                    return None # No es un AI Vault
                
                salt = f.read(16)
                nonce = f.read(12)
                encrypted_data = f.read()
            
            self._derive_key(salt)
            aesgcm = AESGCM(self.key)
            decrypted_data = aesgcm.decrypt(nonce, encrypted_data, self.MAGIC_HEADER)
            return json.loads(decrypted_data.decode())
        except Exception as e:
            print(f"Error al abrir bóveda: {e}")
            return None

    def add_file(self, file_path):
        """Añade un archivo real al contenedor binario."""
        metadata = self.open_vault()
        if metadata is None: return False
        
        with open(file_path, "rb") as f:
            file_content = f.read()
        
        file_name = os.path.basename(file_path)
        # Codificamos el binario en base64 para el JSON (Sencillo para el prototipo)
        # Nota: Para contenedores Gigantes, se usaría un stream binario con offsets.
        metadata["files"].append({
            "name": file_name,
            "size": len(file_content),
            "data": base64.b64encode(file_content).decode('ascii')
        })
        
        return self._save_metadata(metadata)

    def extract_file(self, file_name, target_dir):
        """Extrae un archivo del contenedor al disco real."""
        metadata = self.open_vault()
        if metadata is None: return False
        
        for f_info in metadata["files"]:
            if f_info["name"] == file_name:
                content = base64.b64decode(f_info["data"])
                with open(os.path.join(target_dir, file_name), "wb") as f:
                    f.write(content)
                return True
        return False

    def delete_file(self, file_name):
        """Remueve un archivo del índice del contenedor."""
        metadata = self.open_vault()
        if metadata is None: return False
        
        new_files = [f for f in metadata["files"] if f["name"] != file_name]
        metadata["files"] = new_files
        return self._save_metadata(metadata)

    def _save_metadata(self, metadata):
        """Cifra y guarda el estado actual del contenedor."""
        try:
            self._derive_key(self.salt)
            aesgcm = AESGCM(self.key)
            nonce = os.urandom(12)
            
            data = json.dumps(metadata).encode()
            encrypted_data = aesgcm.encrypt(nonce, data, self.MAGIC_HEADER)
            
            with open(self.vault_path, "wb") as f:
                f.write(self.MAGIC_HEADER)
                f.write(self.salt)
                f.write(nonce)
                f.write(encrypted_data)
            return True
        except:
            return False
