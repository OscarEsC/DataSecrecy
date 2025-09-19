package main

import (
	"DataSecrecy/src/subcommand"
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/google/subcommands"
)

// Class definition to represent an object used to encrypt files
type encrypt struct {
	publicKeyPath  string
	inputFilePath  string
	outputFilePath string
}

// This is the subcommand name. It will be used in the command line
func (*encrypt) Name() string { return "encrypt" }

// Synopsis of the command
func (*encrypt) Synopsis() string { return "Encrypt a file." }

// Help the user about how to use this subcommand
func (*encrypt) Usage() string {
	return `encrypt --publicKeyPath <path> --inputFilePath <path> --outputFilePath <path>
  Store encrypted content in outputFilePath
`
}

// Define the flags used by this subcommand
func (p *encrypt) SetFlags(f *flag.FlagSet) {
	f.StringVar(&p.publicKeyPath, "publicKeyPath", "", "public key file path to use for encryption")
	f.StringVar(&p.inputFilePath, "inputFilePath", "", "file path to encrypt")
	f.StringVar(&p.outputFilePath, "outputFilePath", "", "file path to store encrypted content")
}

// Function to invoke the subcommand
func (p *encrypt) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	fmt.Println("Encrypting file...")
	subcommand.EncryptFile(p.publicKeyPath, p.inputFilePath, p.outputFilePath)
	return subcommands.ExitSuccess
}

// Class definition to represent an object used to encrypt files using hybrid encryption
type hybridEncrypt struct {
	publicKeyPath  string
	inputFilePath  string
	outputFilePath string
}

// This is the subcommand name. It will be used in the command line
func (*hybridEncrypt) Name() string { return "hybridEncrypt" }

// Synopsis of the command
func (*hybridEncrypt) Synopsis() string { return "Encrypt a file using RSA and AES" }

// Help the user about how to use this subcommand
func (*hybridEncrypt) Usage() string {
	return `hybridEncrypt --publicKeyPath <path> --inputFilePath <path> --outputFilePath <path>
  Store encrypted content in outputFilePath. Store the AEs key used for encryption in <outputFilePath>.key
`
}

// Define the flags used by this subcommand
func (p *hybridEncrypt) SetFlags(f *flag.FlagSet) {
	f.StringVar(&p.publicKeyPath, "publicKeyPath", "", "public key file path to use for encryption")
	f.StringVar(&p.inputFilePath, "inputFilePath", "", "file path to encrypt")
	f.StringVar(&p.outputFilePath, "outputFilePath", "", "file path to store encrypted content")
}

// Function to invoke the subcommand
func (p *hybridEncrypt) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	fmt.Println("Encrypting file...")
	subcommand.HybridEncryption(p.publicKeyPath, p.inputFilePath, p.outputFilePath)
	return subcommands.ExitSuccess
}

// Class definition to represent an object used to decrypt files
type decrypt struct {
	privateKeyPath string
	inputFilePath  string
	outputFilePath string
}

// This is the subcommand name. It will be used in the command line
func (*decrypt) Name() string { return "decrypt" }

// Synopsis of the command
func (*decrypt) Synopsis() string { return "Decrypt a file." }

// Help the user about how to use this subcommand
func (*decrypt) Usage() string {
	return `decrypt --privateKeyPath <path> --inputFilePath <path> --outputFilePath <path>
  Store decrypted content in outputFilePath
`
}

// Define the flags used by this subcommand
func (p *decrypt) SetFlags(f *flag.FlagSet) {
	f.StringVar(&p.privateKeyPath, "privateKeyPath", "", "private key file path to use for decryption")
	f.StringVar(&p.inputFilePath, "inputFilePath", "", "file path to decrypt")
	f.StringVar(&p.outputFilePath, "outputFilePath", "", "file path to store decrypted content")
}

// Function to invoke the subcommand
func (p *decrypt) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	fmt.Println("\nDecrypting file...")
	subcommand.DecryptFile(p.privateKeyPath, p.inputFilePath, p.outputFilePath)
	return subcommands.ExitSuccess
}

// Class definition to represent an object used to decrypt files using hybrid encryption
type hybridDecrypt struct {
	privateKeyPath string
	inputFilePath  string
	outputFilePath string
}

// This is the subcommand name. It will be used in the command line
func (*hybridDecrypt) Name() string { return "hybridDecrypt" }

// Synopsis of the command
func (*hybridDecrypt) Synopsis() string { return "Decrypt a file using RSA and AES" }

// Help the user about how to use this subcommand
func (*hybridDecrypt) Usage() string {
	return `hybridDecrypt --privateKeyPath <path> --inputFilePath <path> --outputFilePath <path>
  Store decrypted content in outputFilePath. It is expected to have the encrypted aes key in <inputFilePath>.key
`
}

// Define the flags used by this subcommand
func (p *hybridDecrypt) SetFlags(f *flag.FlagSet) {
	f.StringVar(&p.privateKeyPath, "privateKeyPath", "", "private key file path to use for decryption")
	f.StringVar(&p.inputFilePath, "inputFilePath", "", "file path to decrypt")
	f.StringVar(&p.outputFilePath, "outputFilePath", "", "file path to store decrypted content")
}

// Function to invoke the subcommand
func (p *hybridDecrypt) Execute(_ context.Context, f *flag.FlagSet, _ ...interface{}) subcommands.ExitStatus {
	fmt.Println("\nDecrypting file...")
	subcommand.HybridDecryption(p.privateKeyPath, p.inputFilePath, p.outputFilePath)
	return subcommands.ExitSuccess
}

func main() {
	// Register all subcommands this application supports
	// Pre defined subcommands
	subcommands.Register(subcommands.HelpCommand(), "")
	subcommands.Register(subcommands.FlagsCommand(), "")
	subcommands.Register(subcommands.CommandsCommand(), "")
	// Custom subcommands
	subcommands.Register(&encrypt{}, "")
	subcommands.Register(&decrypt{}, "")
	subcommands.Register(&hybridEncrypt{}, "")
	subcommands.Register(&hybridDecrypt{}, "")

	flag.Parse()
	ctx := context.Background()
	os.Exit(int(subcommands.Execute(ctx)))
}
