package crypto

import (
	"crypto/mlkem"
)

// MLKEMScheme defines the interface for ML-KEM operations.
type MLKEMScheme interface {
	GenerateKeyPair() (MLKEMPrivateKey, MLKEMPublicKey, error)
	NewPublicKey(b []byte) (MLKEMPublicKey, error)
	NewPrivateKey(b []byte) (MLKEMPrivateKey, error)
	PublicKeySize() int
	CiphertextSize() int
	SharedKeySize() int
	Name() string
}

// MLKEMPublicKey is the interface for an ML-KEM public key.
type MLKEMPublicKey interface {
	Bytes() []byte
	Encapsulate() (sharedKey []byte, ciphertext []byte, err error)
}

// MLKEMPrivateKey is the interface for an ML-KEM private key.
type MLKEMPrivateKey interface {
	Bytes() []byte
	Decapsulate(ciphertext []byte) (sharedKey []byte, err error)
	Public() MLKEMPublicKey
}

// --- ML-KEM-768 Implementation ---

type MLKEM768 struct{}

func (s MLKEM768) Name() string { return "ML-KEM-768" }

func (s MLKEM768) GenerateKeyPair() (MLKEMPrivateKey, MLKEMPublicKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return &mlkem768PrivateKey{dk}, &mlkem768PublicKey{dk.EncapsulationKey()}, nil
}

func (s MLKEM768) NewPublicKey(b []byte) (MLKEMPublicKey, error) {
	ek, err := mlkem.NewEncapsulationKey768(b)
	if err != nil {
		return nil, err
	}
	return &mlkem768PublicKey{ek}, nil
}

func (s MLKEM768) NewPrivateKey(b []byte) (MLKEMPrivateKey, error) {
	dk, err := mlkem.NewDecapsulationKey768(b)
	if err != nil {
		return nil, err
	}
	return &mlkem768PrivateKey{dk}, nil
}

func (s MLKEM768) PublicKeySize() int {
	return 1184
}

func (s MLKEM768) CiphertextSize() int {
	return 1088
}

func (s MLKEM768) SharedKeySize() int {
	return 32
}

type mlkem768PublicKey struct {
	k *mlkem.EncapsulationKey768
}

func (k *mlkem768PublicKey) Bytes() []byte {
	return k.k.Bytes()
}

func (k *mlkem768PublicKey) Encapsulate() ([]byte, []byte, error) {
	ss, ct := k.k.Encapsulate()
	return ss, ct, nil
}

type mlkem768PrivateKey struct {
	k *mlkem.DecapsulationKey768
}

func (k *mlkem768PrivateKey) Bytes() []byte {
	return k.k.Bytes()
}

func (k *mlkem768PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	return k.k.Decapsulate(ciphertext)
}

func (k *mlkem768PrivateKey) Public() MLKEMPublicKey {
	return &mlkem768PublicKey{k.k.EncapsulationKey()}
}

// --- ML-KEM-1024 Implementation ---

type MLKEM1024 struct{}

func (s MLKEM1024) Name() string { return "ML-KEM-1024" }

func (s MLKEM1024) GenerateKeyPair() (MLKEMPrivateKey, MLKEMPublicKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return &mlkem1024PrivateKey{dk}, &mlkem1024PublicKey{dk.EncapsulationKey()}, nil
}

func (s MLKEM1024) NewPublicKey(b []byte) (MLKEMPublicKey, error) {
	ek, err := mlkem.NewEncapsulationKey1024(b)
	if err != nil {
		return nil, err
	}
	return &mlkem1024PublicKey{ek}, nil
}

func (s MLKEM1024) NewPrivateKey(b []byte) (MLKEMPrivateKey, error) {
	dk, err := mlkem.NewDecapsulationKey1024(b)
	if err != nil {
		return nil, err
	}
	return &mlkem1024PrivateKey{dk}, nil
}

func (s MLKEM1024) PublicKeySize() int {
	return 1568
}

func (s MLKEM1024) CiphertextSize() int {
	return 1568
}

func (s MLKEM1024) SharedKeySize() int {
	return 32
}

type mlkem1024PublicKey struct {
	k *mlkem.EncapsulationKey1024
}

func (k *mlkem1024PublicKey) Bytes() []byte {
	return k.k.Bytes()
}

func (k *mlkem1024PublicKey) Encapsulate() ([]byte, []byte, error) {
	ss, ct := k.k.Encapsulate()
	return ss, ct, nil
}

type mlkem1024PrivateKey struct {
	k *mlkem.DecapsulationKey1024
}

func (k *mlkem1024PrivateKey) Bytes() []byte {
	return k.k.Bytes()
}

func (k *mlkem1024PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	return k.k.Decapsulate(ciphertext)
}

func (k *mlkem1024PrivateKey) Public() MLKEMPublicKey {
	return &mlkem1024PublicKey{k.k.EncapsulationKey()}
}
