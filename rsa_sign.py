from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
import os

def generate_keys():
    # Generowanie pary kluczy RSA
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    return private_key, public_key

def sign_file(file_path, private_key):
    with open(file_path, 'rb') as f:
        data = f.read()
    
    # Podpisywanie danych przy użyciu klucza prywatnego
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    
    # Zapis podpisu do osobnego pliku
    with open(file_path + ".sig", 'wb') as f:
        f.write(signature)
    
    print(f"Utworzono podpis cyfrowy: {file_path}.sig")

def verify_signature(file_path, signature_path, public_key):
    with open(file_path, 'rb') as f:
        data = f.read()
    
    with open(signature_path, 'rb') as f:
        signature = f.read()
    
    try:
        # Weryfikacja podpisu przy użyciu klucza publicznego
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Weryfikacja zakończona SUKCESEM: Podpis jest prawidłowy.")
        return True
    except Exception:
        print("Weryfikacja zakończona NIEPOWODZENIEM: Podpis jest nieprawidłowy lub plik został zmieniony!")
        return False

if __name__ == "__main__":
    TEST_FILE = "document_to_sign.txt"
    
    # Tworzenie pliku testowego
    with open(TEST_FILE, "wb") as f:
        f.write(b"Oficjalny dokument do podpisu cyfrowego.")
    
    # 1. Generowanie kluczy
    priv, pub = generate_keys()
    
    # 2. Podpisywanie
    sign_file(TEST_FILE, priv)
    
    # 3. Weryfikacja (Poprawna)
    verify_signature(TEST_FILE, TEST_FILE + ".sig", pub)
    
    # 4. Próba oszustwa - zmiana pliku
    print("\n--- TEST INTEGRALNOŚCI: Zmiana zawartości pliku ---")
    with open(TEST_FILE, "wb") as f:
        f.write(b"ZMIENIONA zawartosc dokumentu!")
    
    verify_signature(TEST_FILE, TEST_FILE + ".sig", pub)
