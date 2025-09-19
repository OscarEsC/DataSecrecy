package subcommand

import (
	"DataSecrecy/src/helpers"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"os"
)

// Decrypt a file using a private key.
// The file is decrypted using the RSA OAEP with SHA-256 and PKCS#1v2.0 padding scheme.
// The input file is expected to be encrypted with the public key.
// If the file is too long to be decrypted with the given private key, an error is returned.
// The decrypted content is written to the output file path.
func DecryptFile(privateKeyPath string, inputFilePath string, outputFilePath string) error {
	priv, err := helpers.ReadPrivateKey(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read private key: %v", err)
	}

	inputFileContent, err := os.ReadFile(inputFilePath)
	if err != nil {
		return fmt.Errorf("failed to read input file: %v", err)
	}

	// 34 are for the bytes used by sha256
	if len(inputFileContent) > priv.N.BitLen()-34 {
		return fmt.Errorf("this file can not be decrypted with this public key. The file is too long")
	}

	label := []byte("encryption")
	decryptedContent, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, inputFileContent, label)
	if err != nil {
		return fmt.Errorf("failed to decrypt content: %v", err)
	}

	fmt.Println("Decryption successful.")
	os.WriteFile(outputFilePath, decryptedContent, 0644)

	return nil
}

// HybridDecryption is a function that decrypts a file using a private key.
// It reads the private key from a file, reads the encrypted AES key from the input file,
// decrypts the AES key using the private key, and then decrypt the file with the AES key.
// If there is an error reading the private key, reading the encrypted AES key, decrypting the AES key,
// or decrypting the file, it returns an error.
// The decrypted content is written to the output file path.
func HybridDecryption(privateKeyPath string, inputFilePath string, outputFilePath string) error {
	privateKey, err := helpers.ReadPrivateKey(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read private key: %v", err)
	}

	// Read the encrypted AES key from the input file
	encryptedKey, err := os.ReadFile(inputFilePath + ".key")
	if err != nil {
		return fmt.Errorf("failed to open input file: %v", err)
	}

	aesKey, err := rsa.DecryptPKCS1v15(rand.Reader, privateKey, encryptedKey)
	if err != nil {
		return fmt.Errorf("failed decrypting AES key: %v", err)
	}

	if err := decryptFileWithAES(aesKey, inputFilePath, outputFilePath); err != nil {
		return fmt.Errorf("failed to decrypt file: %v", err)
	}

	fmt.Println("Decryption successful.")
	return nil
}

// decryptFileWithAES is a function that decrypts a file using an AES key.
// It reads the file at inputPath, decrypts it using the AES key, and then writes the decrypted content to the output file path.
// If there is an error reading the input file, creating a new AES cipher, creating a new GCM, decrypting the file, or writing the output file, it returns an error.
func decryptFileWithAES(key []byte, inputPath, outputPath string) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("failed reading input file: %v", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("failed trying to create a new AES cipher from given key: %v", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("failed trying to create a new GCM cipher from given key: %w", err)
	}

	nonceSize := aesGCM.NonceSize()
	if len(data) < nonceSize {
		return fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]

	decryptedContent, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return fmt.Errorf("failed decrypting file with given key: %v", err)
	}

	if err := os.WriteFile(outputPath, decryptedContent, 0600); err != nil {
		return fmt.Errorf("failed writing output file: %v", err)
	}

	return nil
}
