# sct-generator

A command-line tool for generating Signed Certificate Timestamps (SCTs) from a provided key.

## Usage

```bash
sct-generator -key <seed-file> -cert <certificate.pem> [-issuer <issuer.pem>] [-timestamp <ms>]
```

### Flags

- `-key` (required): Path to the seed file created by `sunlight-keygen`
- `-cert` (required): Path to the certificate PEM file
- `-issuer` (optional): Path to issuer PEM file (required for pre-certificates)
- `-timestamp` (optional): Timestamp in ms since epoch. Defaults to now()

### Output

The tool outputs a JSON object in the RFC 6962 `AddChainResponse` format.
These SCTs have no extensions (specifically, they do not include the leaf index
extension from static-ct-api).

## Building

```bash
cd sct-generator
go build
```

## Example

```bash
# Generate an SCT for a certificate
./sct-generator -key /tmp/log-seed -cert /path/to/certificate.pem

# With custom timestamp
./sct-generator -key /tmp/log-seed -cert /path/to/certificate.pem -timestamp 1234567890000
```

### Pre-certificate Support

For pre-certificates, the tool:
- Automatically detects the CT poison extension
- Builds the defanged TBSCertificate
- **Does NOT support PreCertificate Signing Certificates**
- Computes the `IssuerKeyHash` from the provided issuer certificate

**Important**: When generating SCTs for pre-certificates, you must provide the
issuer certificate using the `-issuer` flag. If not provided, the
`IssuerKeyHash` will just be set to zero.

