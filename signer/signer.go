package signer

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func parseMLDSAPublicKey(derBytes []byte) (crypto.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKIX public key: %w", err)
	}

	switch pub.(type) {
	case *mldsa.PublicKey:
		return pub, nil
	default:
		return nil, fmt.Errorf("unexpected public key type: %T", pub)
	}
}

type Signer struct {
	keyId       string
	client      *kms.Client
	signTimeout time.Duration
	algorithm   types.SigningAlgorithmSpec
	pubKey      crypto.PublicKey
}

func NewSigner(client *kms.Client, keyId string) (*Signer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	desc, err := client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &keyId})
	if err != nil {
		return nil, fmt.Errorf("describe key: %w", err)
	}
	keySpec := desc.KeyMetadata.KeySpec

	var alg types.SigningAlgorithmSpec
	switch keySpec {
	case types.KeySpecMlDsa44, types.KeySpecMlDsa65, types.KeySpecMlDsa87:
		alg = types.SigningAlgorithmSpecMlDsaShake256
	default:
		return nil, fmt.Errorf("unsupported key spec: %s", keySpec)
	}

	pubKeyPB, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyId})
	if err != nil {
		return nil, fmt.Errorf("get public key: %w", err)
	}

	pubKey, err := parseMLDSAPublicKey(pubKeyPB.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}

	return &Signer{
		keyId:       keyId,
		client:      client,
		signTimeout: 15 * time.Second,
		algorithm:   alg,
		pubKey:      pubKey,
	}, nil
}

func (s *Signer) Public() crypto.PublicKey { return s.pubKey }

func (s *Signer) HashFunc() crypto.Hash {
	return 0
}

func (s *Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.signTimeout)
	defer cancel()

	res, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyId,
		Message:          digest,
		SigningAlgorithm: s.algorithm,
		MessageType:      types.MessageTypeDigest,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}
	return res.Signature, nil
}
