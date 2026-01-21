package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/trillian/ctfe"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	"filippo.io/keygen"
	"filippo.io/sunlight"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"
)

func main() {
	keyFlag := flag.String("key", "", "path to the key seed file (required)")
	certFlag := flag.String("cert", "", "path to the certificate PEM file (required)")
	issuerFlag := flag.String("issuer", "", "path to the issuer certificate PEM file (required for pre-certificates)")
	timestampFlag := flag.Int64("timestamp", 0, "timestamp in milliseconds (default: current time)")
	flag.Parse()

	if *keyFlag == "" || *certFlag == "" {
		fmt.Fprintln(os.Stderr, "usage: sct-generator -key <seed file> -cert <certificate.pem> [-issuer <issuer.pem>] [-timestamp <ms>]")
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

// loadKey loads the seed file and derives the ECDSA P-256 key
func loadKey(path string) (*ecdsa.PrivateKey, [sha256.Size]byte, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to read seed file: %w", err)
	}
	if len(seed) != 32 {
		return nil, [sha256.Size]byte{}, fmt.Errorf("seed file must be exactly 32 bytes")
	}

	// Derive ECDSA key using the same method as sunlight-keygen
	ecdsaSecret := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, seed, []byte("sunlight"), []byte("ECDSA P-256 log key")), ecdsaSecret); err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to derive ECDSA secret: %w", err)
	}

	key, err := keygen.ECDSA(elliptic.P256(), ecdsaSecret)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to generate ECDSA key: %w", err)
	}

	// Compute log ID (SHA-256 of the public key SPKI)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to marshal public key: %w", err)
	}
	logID := sha256.Sum256(spki)

	return key, logID, nil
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
