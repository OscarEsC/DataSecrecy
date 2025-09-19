# DataSecrecy

DataSecrecy is a command-line tool for encrypting and decrypting files. It combines the strength of RSA for key exchange and AES for data encryption to provide secure data storage.

## Features

- Encrypt files using only RSA.
- Decrypt files using only RSA.
- Encrypt files using RSA and AES hybrid encryption.
- Decrypt files encrypted with RSA and AES hybrid encryption.

## Usage

To use DataSecrecy, you need to create RSA public and private keys. You can do this by running the following commands:

```bash
openssl genrsa -out mykey.pem 2048
openssl rsa -in mykey.pem -pubout -outform PEM > mykey.pub
```

To encrypt a small file, use the following command:

```bash
go run main.go encrypt -publicKeyPath <path_to_public_key_file> -inputFilePath <path_to_input_file_to_encrypt> -outputFilePath <path_to_encrypted_output_file>
```

To decrypt a small file, use the following command:

```bash
go run main.go decrypt -privateKeyPath <path_to_private_key_file> -inputFilePath <path_to_encrypted_input_file> -outputFilePath <path_to_decrypted_output_file>
```

To encrypt a large file using hybrid encryption, use the following command:

```bash
go run main.go hybridEncrypt -publicKeyPath <path_to_public_key_file> -inputFilePath <path_to_input_file_to_encrypt> -outputFilePath <path_to_encrypted_output_file>
```

To decrypt a large file encrypted with hybrid encryption, use the following command:

```bash
go run main.go hybridDecrypt -privateKeyPath <path_to_private_key_file> -inputFilePath <path_to_encrypted_input_file> -outputFilePath <path_to_decrypted_output_file>
```

## Encryption with RSA

For small files, we can encrypt/decrypt using an RSA key.
> **_NOTE:_**  The file size must be smaller than key length

## Encryption with Hybrid Encryption

For normal files, we can use instead an hybrid encryption which combines assymetric + symmetric algorithms.
We use the RSA public key to encrypt a unique AES key. With this AES key we encrypt the file

For decryption the behavior is similar: We use the RSA private key to decrypt the associated AES key
Then use that key to decrypt the entire file