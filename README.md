# sanad-verify-go

Offline verification library for Sanad Sign attestations in Go. Byte-identical canonicalisation and protocol as `@cognoshift/sanad-verify` (Node) and `sanad-verify` (Python). Zero external dependencies — standard library only. Go 1.21+.

Built for Kubernetes operators, platform teams, and Go-native CI/CD pipelines.

## Install

```bash
go get github.com/cognoshift/sanad-verify-go@latest
```

## Verify a single attestation

```go
package main

import (
    "encoding/json"
    "fmt"
    "net/http"

    sanad "github.com/cognoshift/sanad-verify-go"
)

func main() {
    resp, _ := http.Get("https://sanad.cognoshift.in/api/sign/registry/<id>")
    defer resp.Body.Close()

    var row sanad.AttestationRow
    json.NewDecoder(resp.Body).Decode(&row)

    result, err := sanad.VerifyAttestation(row)
    if err != nil { panic(err) }
    fmt.Printf("%+v\n", result)   // {Valid:true SignatureValid:true HashMatch:true ComputedHash:...}
}
```

## Replay the hash chain

```go
result := sanad.VerifyChain(entries, sanad.Genesis)
fmt.Println(result.Valid)
if !result.Valid {
    fmt.Printf("break at: %s (mismatch: %+v)\n", result.BreakAt, result.FirstMismatch)
}
```

## Interoperability

A signature produced in Node, Python, or Go verifies in any of the other two languages. All three implementations share the same:

- Canonical JSON (sorted keys, compact separators, UTF-8 preserved)
- SHA-256 hashing
- Ed25519 signature + PKCS#8 / SPKI key serialisation
- Hash-chain formula `SHA-256(event_hash || previous_chain_hash)`

Cross-language interop proof: see `cli/sanad-verify-python/cross_lang_test.py` in the parent repository.

## License

Apache-2.0
