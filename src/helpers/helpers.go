package helpers

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// Reads a private key from a file and returns it as an rsa.PrivateKey.
// If there is an error reading the file or decoding the private key, it returns nil and the error.
func ReadPrivateKey(privateKeyPath string) (*rsa.PrivateKey, error) {
	privKeyData, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(privKeyData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode private key")
	}

	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return priv.(*rsa.PrivateKey), nil
}

// Reads a public key from a file and returns it as an rsa.PublicKey.
// If there is an error reading the file or decoding the public key, it returns nil and the error.
func ReadPublicKey(publicKeyPath string) (*rsa.PublicKey, error) {
	pubKeyData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(pubKeyData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode public key")
	}
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	return publicKey.(*rsa.PublicKey), nil
}
