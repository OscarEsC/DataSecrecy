package subcommand

import (
	"DataSecrecy/src/helpers"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

func EncryptFile(publicKeyPath string, inputFilePath string, outputFilePath string) error {
	publicKey, err := helpers.ReadPublicKey(publicKeyPath)
	if err != nil {
		fmt.Printf("Failed to read public key: %v\n", err)
		return err
	}
	inputFileContent, err := os.ReadFile(inputFilePath)
	if err != nil {
		fmt.Printf("Failed to read input file: %v\n", err)
		return err
	}

	// 34 are for the bytes used by sha256
	if len(inputFileContent) > publicKey.N.BitLen()-34 {
		fmt.Println("This file can not be encrypted with this public key. The file is too long.")
		return nil
	}

	label := []byte("encryption")

	encryptedContent, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, inputFileContent, label)
	if err != nil {
		fmt.Printf("Failed to encrypt content: %v\n", err)
		return err
	}
	fmt.Println("Encryption successful.")
	os.WriteFile(outputFilePath, encryptedContent, 0600)

	return nil
}

func HybridEncryption(publicKeyPath string, inputFilePath string, outputFilePath string) error {
	publicKey, err := helpers.ReadPublicKey(publicKeyPath)
	if err != nil {
		fmt.Printf("Failed to read public key: %v\n", err)
		return err
	}

	// Generate a random AES key
	aesKey := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, aesKey); err != nil {
		fmt.Printf("Failed to generate AES key: %v\n", err)
		return err
	}

	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, publicKey, aesKey)
	if err != nil {
		fmt.Printf("Failed to encrypt AES key: %v\n", err)
		return err
	}

	// Encrypt the file with AES
	if err := encryptFileWithAES(aesKey, inputFilePath, outputFilePath); err != nil {
		fmt.Printf("Failed to encrypt file: %v\n", err)
		return err
	}

	outputKeyFile, err := os.Create(outputFilePath + ".key")
	if err != nil {
		fmt.Printf("Failed to create output file: %v\n", err)
		return err
	}
	defer outputKeyFile.Close()

	if _, err := outputKeyFile.Write(encryptedKey); err != nil {
		fmt.Printf("Failed to write output file: %v\n", err)
		return err
	}

	return nil
}

func encryptFileWithAES(key []byte, inputPath, outputPath string) error {
	plaintext, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("failed to read input file: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("new cipher: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("new GCM: %w", err)
	}

	nonce := make([]byte, aesGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := aesGCM.Seal(nil, nonce, plaintext, nil)

	outData := append(nonce, ciphertext...)
	if err := os.WriteFile(outputPath, outData, 0600); err != nil {
		return fmt.Errorf("write file: %w", err)
	}

	return nil
}
