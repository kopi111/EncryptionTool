#!/usr/bin/env python3
"""
File and Text Encryption Tool
Encrypt and decrypt files or text using AES-256, RSA, and other algorithms.

Author: Security Tools
License: MIT
"""

import argparse
import os
import json
from base64 import b64encode, b64decode
from getpass import getpass
from colorama import Fore, Style, init

init(autoreset=True)

try:
    from Crypto.Cipher import AES, PKCS1_OAEP
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes
    from Crypto.Protocol.KDF import PBKDF2
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print(f"{Fore.RED}[!] pycryptodome not installed")
    print(f"{Fore.YELLOW}[!] Install with: pip install pycryptodome")
    exit(1)


class EncryptionTool:
    def __init__(self):
        self.aes_key_size = 32  # 256 bits
        self.salt_size = 16
        self.iv_size = 16

    def derive_key(self, password, salt):
        """Derive encryption key from password using PBKDF2"""
        return PBKDF2(password, salt, dkLen=self.aes_key_size, count=100000)

    def encrypt_aes(self, data, password):
        """Encrypt data using AES-256"""
        # Generate random salt and IV
        salt = get_random_bytes(self.salt_size)
        iv = get_random_bytes(self.iv_size)

        # Derive key from password
        key = self.derive_key(password, salt)

        # Create cipher and encrypt
        cipher = AES.new(key, AES.MODE_CBC, iv)

        # Pad data to block size
        padding_length = AES.block_size - (len(data) % AES.block_size)
        padded_data = data + bytes([padding_length] * padding_length)

        # Encrypt
        ciphertext = cipher.encrypt(padded_data)

        # Return salt + iv + ciphertext
        return salt + iv + ciphertext

    def decrypt_aes(self, encrypted_data, password):
        """Decrypt data using AES-256"""
        try:
            # Extract salt, IV, and ciphertext
            salt = encrypted_data[:self.salt_size]
            iv = encrypted_data[self.salt_size:self.salt_size + self.iv_size]
            ciphertext = encrypted_data[self.salt_size + self.iv_size:]

            # Derive key from password
            key = self.derive_key(password, salt)

            # Create cipher and decrypt
            cipher = AES.new(key, AES.MODE_CBC, iv)
            padded_data = cipher.decrypt(ciphertext)

            # Remove padding
            padding_length = padded_data[-1]
            data = padded_data[:-padding_length]

            return data
        except Exception as e:
            raise Exception(f"Decryption failed: {str(e)}")

    def generate_rsa_keypair(self, key_size=2048):
        """Generate RSA key pair"""
        key = RSA.generate(key_size)
        private_key = key.export_key()
        public_key = key.publickey().export_key()
        return private_key, public_key

    def encrypt_rsa(self, data, public_key):
        """Encrypt data using RSA public key"""
        try:
            rsa_key = RSA.import_key(public_key)
            cipher = PKCS1_OAEP.new(rsa_key)

            # RSA can only encrypt small amounts of data
            # For larger data, use hybrid encryption (RSA + AES)
            max_chunk_size = rsa_key.size_in_bytes() - 42  # OAEP overhead

            if len(data) > max_chunk_size:
                # Hybrid encryption: encrypt data with AES, encrypt AES key with RSA
                aes_key = get_random_bytes(32)
                iv = get_random_bytes(16)

                # Encrypt data with AES
                cipher_aes = AES.new(aes_key, AES.MODE_CBC, iv)
                padding_length = AES.block_size - (len(data) % AES.block_size)
                padded_data = data + bytes([padding_length] * padding_length)
                ciphertext = cipher_aes.encrypt(padded_data)

                # Encrypt AES key with RSA
                encrypted_key = cipher.encrypt(aes_key + iv)

                # Return encrypted key + ciphertext
                return b'HYBRID:' + encrypted_key + ciphertext
            else:
                # Direct RSA encryption for small data
                return cipher.encrypt(data)

        except Exception as e:
            raise Exception(f"RSA encryption failed: {str(e)}")

    def decrypt_rsa(self, encrypted_data, private_key):
        """Decrypt data using RSA private key"""
        try:
            rsa_key = RSA.import_key(private_key)
            cipher = PKCS1_OAEP.new(rsa_key)

            # Check if hybrid encryption was used
            if encrypted_data.startswith(b'HYBRID:'):
                encrypted_data = encrypted_data[7:]  # Remove prefix
                key_size = rsa_key.size_in_bytes()

                # Extract encrypted key and ciphertext
                encrypted_key = encrypted_data[:key_size]
                ciphertext = encrypted_data[key_size:]

                # Decrypt AES key
                decrypted_key = cipher.decrypt(encrypted_key)
                aes_key = decrypted_key[:32]
                iv = decrypted_key[32:]

                # Decrypt data with AES
                cipher_aes = AES.new(aes_key, AES.MODE_CBC, iv)
                padded_data = cipher_aes.decrypt(ciphertext)

                # Remove padding
                padding_length = padded_data[-1]
                data = padded_data[:-padding_length]

                return data
            else:
                # Direct RSA decryption
                return cipher.decrypt(encrypted_data)

        except Exception as e:
            raise Exception(f"RSA decryption failed: {str(e)}")

    def encrypt_file(self, input_file, output_file, password=None, public_key_file=None):
        """Encrypt a file"""
        try:
            # Read input file
            with open(input_file, 'rb') as f:
                data = f.read()

            print(f"{Fore.CYAN}[*] Read {len(data)} bytes from {input_file}")

            # Encrypt based on method
            if public_key_file:
                print(f"{Fore.CYAN}[*] Encrypting with RSA...")
                with open(public_key_file, 'rb') as f:
                    public_key = f.read()
                encrypted_data = self.encrypt_rsa(data, public_key)
            elif password:
                print(f"{Fore.CYAN}[*] Encrypting with AES-256...")
                encrypted_data = self.encrypt_aes(data, password.encode())
            else:
                raise Exception("No password or public key provided")

            # Write encrypted file
            with open(output_file, 'wb') as f:
                f.write(encrypted_data)

            print(f"{Fore.GREEN}[+] File encrypted successfully: {output_file}")
            print(f"{Fore.GREEN}[+] Encrypted size: {len(encrypted_data)} bytes")

        except Exception as e:
            print(f"{Fore.RED}[!] Encryption failed: {e}")

    def decrypt_file(self, input_file, output_file, password=None, private_key_file=None):
        """Decrypt a file"""
        try:
            # Read encrypted file
            with open(input_file, 'rb') as f:
                encrypted_data = f.read()

            print(f"{Fore.CYAN}[*] Read {len(encrypted_data)} bytes from {input_file}")

            # Decrypt based on method
            if private_key_file:
                print(f"{Fore.CYAN}[*] Decrypting with RSA...")
                with open(private_key_file, 'rb') as f:
                    private_key = f.read()
                data = self.decrypt_rsa(encrypted_data, private_key)
            elif password:
                print(f"{Fore.CYAN}[*] Decrypting with AES-256...")
                data = self.decrypt_aes(encrypted_data, password.encode())
            else:
                raise Exception("No password or private key provided")

            # Write decrypted file
            with open(output_file, 'wb') as f:
                f.write(data)

            print(f"{Fore.GREEN}[+] File decrypted successfully: {output_file}")
            print(f"{Fore.GREEN}[+] Decrypted size: {len(data)} bytes")

        except Exception as e:
            print(f"{Fore.RED}[!] Decryption failed: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="File and Text Encryption Tool - AES-256 and RSA",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate RSA key pair
  python3 encryption_tool.py --generate-keys

  # Encrypt file with AES (password)
  python3 encryption_tool.py -e -i document.txt -o document.enc

  # Decrypt file with AES (password)
  python3 encryption_tool.py -d -i document.enc -o document.txt

  # Encrypt file with RSA
  python3 encryption_tool.py -e -i file.txt -o file.enc --public-key public.pem

  # Decrypt file with RSA
  python3 encryption_tool.py -d -i file.enc -o file.txt --private-key private.pem
        """
    )

    parser.add_argument('-e', '--encrypt', action='store_true', help='Encrypt mode')
    parser.add_argument('-d', '--decrypt', action='store_true', help='Decrypt mode')
    parser.add_argument('-i', '--input', help='Input file')
    parser.add_argument('-o', '--output', help='Output file')
    parser.add_argument('-p', '--password', help='Password for AES encryption')
    parser.add_argument('--public-key', help='Public key file for RSA encryption')
    parser.add_argument('--private-key', help='Private key file for RSA decryption')
    parser.add_argument('--generate-keys', action='store_true', help='Generate RSA key pair')
    parser.add_argument('--key-size', type=int, default=2048, help='RSA key size (default: 2048)')

    args = parser.parse_args()

    if not CRYPTO_AVAILABLE:
        return

    tool = EncryptionTool()

    # Generate RSA keys
    if args.generate_keys:
        print(f"{Fore.CYAN}[*] Generating RSA key pair ({args.key_size} bits)...")
        private_key, public_key = tool.generate_rsa_keypair(args.key_size)

        with open('private_key.pem', 'wb') as f:
            f.write(private_key)
        with open('public_key.pem', 'wb') as f:
            f.write(public_key)

        print(f"{Fore.GREEN}[+] Keys generated successfully:")
        print(f"{Fore.GREEN}    Private key: private_key.pem")
        print(f"{Fore.GREEN}    Public key: public_key.pem")
        print(f"{Fore.YELLOW}[!] Keep private key secure!")
        return

    # Validate arguments
    if not args.encrypt and not args.decrypt:
        parser.print_help()
        return

    if not args.input or not args.output:
        print(f"{Fore.RED}[!] Input and output files required")
        return

    # Get password if not using RSA
    password = args.password
    if args.encrypt and not args.public_key and not password:
        password = getpass("Enter encryption password: ")
        confirm = getpass("Confirm password: ")
        if password != confirm:
            print(f"{Fore.RED}[!] Passwords do not match")
            return
    elif args.decrypt and not args.private_key and not password:
        password = getpass("Enter decryption password: ")

    # Perform operation
    print(f"\n{Fore.CYAN}{'='*70}")
    print(f"{Fore.CYAN}Encryption Tool")
    print(f"{Fore.CYAN}{'='*70}\n")

    if args.encrypt:
        tool.encrypt_file(args.input, args.output, password, args.public_key)
    elif args.decrypt:
        tool.decrypt_file(args.input, args.output, password, args.private_key)

    print(f"\n{Fore.CYAN}{'='*70}\n")


if __name__ == "__main__":
    main()
