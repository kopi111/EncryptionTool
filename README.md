# File and Text Encryption Tool

Professional encryption tool supporting AES-256 and RSA encryption for files and text.

## Features
- AES-256 encryption (password-based)
- RSA encryption (public/private key)
- Hybrid encryption for large files
- RSA key pair generation
- PBKDF2 key derivation
- Secure random IV and salt
- Password confirmation

## Installation
```bash
pip install pycryptodome colorama
```

## Usage
```bash
# Generate RSA key pair
python3 encryption_tool.py --generate-keys

# Encrypt file with AES
python3 encryption_tool.py -e -i document.txt -o document.enc

# Decrypt file with AES
python3 encryption_tool.py -d -i document.enc -o document.txt

# Encrypt with RSA public key
python3 encryption_tool.py -e -i file.txt -o file.enc --public-key public.pem

# Decrypt with RSA private key
python3 encryption_tool.py -d -i file.enc -o file.txt --private-key private.pem
```

## Encryption Methods
- **AES-256-CBC**: Symmetric encryption with password
- **RSA-2048/4096**: Asymmetric encryption
- **Hybrid**: RSA + AES for large files

## Security Features
- PBKDF2 with 100,000 iterations
- Random salt and IV generation
- PKCS1_OAEP padding for RSA
- Secure key derivation

## Use Cases
- File encryption/decryption
- Secure file transfer
- Data protection
- Backup encryption

## License
MIT License
