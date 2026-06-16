import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

def encrypt_file(file_path, key):
    # Generowanie losowego IV (Initialization Vector)
    iv = os.urandom(16)
    
    # Inicjalizacja szyfru AES w trybie CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    # Odczyt pliku
    with open(file_path, 'rb') as f:
        data = f.read()
    
    # Padding danych (blok AES ma 128 bitów / 16 bajtów)
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()
    
    # Szyfrowanie
    encrypted_data = encryptor.update(padded_data) + encryptor.finalize()
    
    # Zapis do pliku (IV + zaszyfrowane dane)
    with open(file_path + ".enc", 'wb') as f:
        f.write(iv + encrypted_data)
    
    print(f"Plik został zaszyfrowany i zapisany jako: {file_path}.enc")

def decrypt_file(encrypted_file_path, key):
    # Odczyt zaszyfrowanego pliku
    with open(encrypted_file_path, 'rb') as f:
        file_content = f.read()
    
    # Wyodrębnienie IV (pierwsze 16 bajtów)
    iv = file_content[:16]
    encrypted_data = file_content[16:]
    
    # Inicjalizacja deszyfratora
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    # Deszyfrowanie
    padded_data = decryptor.update(encrypted_data) + decryptor.finalize()
    
    # Usuwanie paddingu
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()
    
    # Zapis zdeszyfrowanego pliku
    with open(encrypted_file_path.replace(".enc", ".dec"), 'wb') as f:
        f.write(data)
    
    print(f"Plik został zdeszyfrowany i zapisany jako: {encrypted_file_path.replace('.enc', '.dec')}")

if __name__ == "__main__":
    # Testowy klucz 32-bajtowy (AES-256)
    # W rzeczywistym scenariuszu klucz powinien być przechowywany bezpiecznie!
    KEY = b'12345678901234567890123456789012' 
    
    TEST_FILE = "test_lab11.txt"
    
    # Tworzenie pliku testowego jeśli nie istnieje
    if not os.path.exists(TEST_FILE):
        with open(TEST_FILE, "w", encoding="utf-8") as f:
            f.write("To jest tajna wiadomość dla Laboratorium 11 - Techniki Kryptograficzne.")
    
    print(f"Oryginalna treść: {open(TEST_FILE, 'r', encoding='utf-8').read()}")
    
    encrypt_file(TEST_FILE, KEY)
    decrypt_file(TEST_FILE + ".enc", KEY)
    
    print(f"Zdeszyfrowana treść: {open(TEST_FILE + '.dec', 'r', encoding='utf-8').read()}")
