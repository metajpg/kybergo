package main

import (
	"crypto/rand"
	"fmt"

	slhdsa "github.com/trailofbits/go-slh-dsa/slh_dsa"
)

func main() {
	// Level 5 (Shake-256s)
	params := slhdsa.SlhDsaShake_256s()
	priv, pub, err := slhdsa.SLHKeygen(params)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Level 5 (Shake-256s) Public Key Size: %d bytes\n", len(pub.Bytes()))

	msg := []byte("test")
	sig, err := slhdsa.SLHSign(rand.Reader, msg, nil, priv)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Level 5 (Shake-256s) Signature Size: %d bytes\n", len(sig.Bytes()))

	// Check Level 1 for comparison
	params1 := slhdsa.SlhDsaShake_128s()
	priv1, pub1, _ := slhdsa.SLHKeygen(params1)
	fmt.Printf("Level 1 (Shake-128s) Public Key Size: %d bytes\n", len(pub1.Bytes()))

	sig1, _ := slhdsa.SLHSign(rand.Reader, msg, nil, priv1)
	fmt.Printf("Level 1 (Shake-128s) Signature Size: %d bytes\n", len(sig1.Bytes()))
}
