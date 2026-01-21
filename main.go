package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/trillian/ctfe"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	"filippo.io/sunlight"
	"golang.org/x/crypto/cryptobyte"
)

func main() {
	keyFlag := flag.String("key", "", "path to the PEM-encoded ECDSA private key (required)")
	certFlag := flag.String("cert", "", "path to the certificate PEM file (required)")
	issuerFlag := flag.String("issuer", "", "path to the issuer certificate PEM file (required for pre-certificates)")
	timestampFlag := flag.Int64("timestamp", 0, "timestamp in milliseconds (default: current time)")
	flag.Parse()

	if *keyFlag == "" || *certFlag == "" {
		fmt.Fprintln(os.Stderr, "usage: sct-generator -key <privkey.pem> -cert <certificate.pem> [-issuer <issuer.pem>] [-timestamp <ms>]")
		flag.PrintDefaults()
		os.Exit(2)
	}

	key, logID, err := loadKey(*keyFlag)
	if err != nil {
		log.Fatalf("failed to load key: %v", err)
	}

	certDER, err := loadCertificate(*certFlag)
	if err != nil {
		log.Fatalf("failed to load certificate: %v", err)
	}

	cert, err := ctx509.ParseCertificate(certDER)
	if err != nil {
		log.Fatalf("failed to parse certificate: %v", err)
	}

	timestamp := *timestampFlag
	if timestamp == 0 {
		timestamp = time.Now().UnixMilli()
	}

	isPrecert, err := ctfe.IsPrecertificate(cert)
	if err != nil {
		log.Fatalf("failed to check if certificate is a precertificate: %v", err)
	}

	var entry *sunlight.LogEntry
	if isPrecert {
		defangedTBS, err := ctx509.BuildPrecertTBS(cert.RawTBSCertificate, nil)
		if err != nil {
			log.Fatalf("failed to build defanged TBS certificate: %v", err)
		}

		var issuerKeyHash [32]byte
		if *issuerFlag == "" {
			log.Println("Warning: No issuer certificate provided. IssuerKeyHash will be set to zero.")
			log.Println("For production use, provide the issuer certificate via -issuer flag.")
		} else {
			issuerDER, err := loadCertificate(*issuerFlag)
			if err != nil {
				log.Fatalf("failed to load issuer certificate: %v", err)
			}
			issuerCert, err := ctx509.ParseCertificate(issuerDER)
			if err != nil {
				log.Fatalf("failed to parse issuer certificate: %v", err)
			}
			issuerKeyHash = sha256.Sum256(issuerCert.RawSubjectPublicKeyInfo)
		}

		entry = &sunlight.LogEntry{
			Certificate:         defangedTBS,
			IsPrecert:           true,
			IssuerKeyHash:       issuerKeyHash,
			PreCertificate:      certDER,
			Timestamp:           timestamp,
			RFC6962ArchivalLeaf: true,
		}
	} else {
		// Build regular certificate entry
		entry = &sunlight.LogEntry{
			Certificate:         certDER,
			IsPrecert:           false,
			Timestamp:           timestamp,
			RFC6962ArchivalLeaf: true,
		}
	}

	signature, err := digitallySign(key, entry.MerkleTreeLeaf())
	if err != nil {
		log.Fatalf("failed to sign SCT: %v", err)
	}

	response := &ct.AddChainResponse{
		SCTVersion: ct.V1,
		Timestamp:  uint64(timestamp),
		ID:         logID[:],
		Extensions: "",
		Signature:  signature,
	}

	jsonBytes, err := json.MarshalIndent(response, "", "  ")
	if err != nil {
		log.Fatalf("failed to encode response: %v", err)
	}

	fmt.Println(string(jsonBytes))
}

// loadKey loads a PEM-encoded ECDSA private key file
func loadKey(path string) (*ecdsa.PrivateKey, [sha256.Size]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to read key file: %w", err)
	}

	// Parse as PEM
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to decode PEM private key")
	}

	if block.Type != "PRIVATE KEY" && block.Type != "EC PRIVATE KEY" {
		return nil, [sha256.Size]byte{}, fmt.Errorf("PEM block is not a private key (type: %s)", block.Type)
	}

	// Try PKCS#8 format first
	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Try EC private key format
		privKey, err = x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf("failed to parse PEM private key: %w", err)
		}
	}

	// Type assert to *ecdsa.PrivateKey
	ecdsaKey, ok := privKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, [sha256.Size]byte{}, fmt.Errorf("private key is not ECDSA")
	}

	// Compute log ID
	spki, err := x509.MarshalPKIXPublicKey(&ecdsaKey.PublicKey)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to marshal public key: %w", err)
	}
	logID := sha256.Sum256(spki)

	return ecdsaKey, logID, nil
}

// loadCertificate loads a PEM-encoded certificate and returns the DER bytes
func loadCertificate(path string) ([]byte, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM certificate")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block is not a certificate (type: %s)", block.Type)
	}

	return block.Bytes, nil
}

// digitallySign produces an encoded digitally-signed signature.
// This reimplements the function from ctlog/ctlog.go
func digitallySign(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	sig, err := k.Sign(nil, h[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(4 /* hash = sha256 */)
	b.AddUint8(3 /* signature = ecdsa */)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sig)
	})
	return b.Bytes()
}
