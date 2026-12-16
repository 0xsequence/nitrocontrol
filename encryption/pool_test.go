package encryption_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/0xsequence/nitrocontrol/enclave"
	"github.com/0xsequence/nitrocontrol/encryption"
	"github.com/0xsequence/nitrocontrol/encryption/data"
	"github.com/0xsequence/nitrocontrol/encryption/shamir"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var dummyPrivKey = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAujDWnWEKVYoHUwieLegkzR2K+4z2Fg3uVEwmZ16iRJiYm5TO
ltLN6BSHaLCqreA1bYXXTFlIG10z2+h16fhkCNKzy4yKwjwUdXJlbBivypQers8h
Pwy1l4c+uID/VX5zXG4y7g7aNc0Ude+lzBvydh9vFz5PwupFzY6ok3czI95ODni7
hn/X/8TBGTyh0eYZu8ehfKy6W9AHbX7D+yL2qebSWWkJBEribptpCcaJi8QPUx9M
HWz8j1j83+M6rnG1FQpLl8VNOO6BXmzb5FNr+6lwEfvwHbht0Azhk0ArMQZ/r0lO
ObAvVDmE2AuudXyWWh5sRrXnXlVitDjTQybQAQIDAQABAoIBAQCYf9Poh0jdkvY4
zkAwvYkW73GcY3JT0gk4xj5WQC6MHKgyFgm3guXfhqD54GmLjK52DD+xaxciQo5t
OdMKVcYpa9qTh4NHX8oqAA6OIRIqzHLtHv3OFGzPtZhrqkx4C+AU/rV8QnH7ywNN
LYIQ0XsfwNNOqFzP+u49VPFCB0m9v7r7mJxeUXp8PDfdhquFT69hpKwNdpzuIDA7
kVOG4ATkkPTGp3AmJj9Vrit9ffi+xlbhrNIuBui9Fxo1v5G6VT2uBhXJU22zl1hS
uYWT4rCOwVQaV/TBDj4T8diDxYpnAXvpO8U+WdqLddhUNaYeDym/HPq2cFsN9VdY
9FYiVl4ZAoGBAOWVsrRAWgFTmx99nUwy6XhobSWgZDrCQiSK50VGzblBdVnmMvyW
Q3LmdqtVQUkZLETx7PZXYkvIzMRP4oWGcViBPaSZ/IqX/kF5WJeXWW7Zgl5HEXTk
GaN26xl7yFjQ5l0f++HAwSW485B2GXvMcdp+6n7OfG6Xo1cg8CgWck5TAoGBAM+c
/h03pASGVvUDNNfeDulyxcXR/PZZTt1YMTqeYLmkbkJcIJVa2uTdDmzcEbGDA0eq
ezMDA+omGB+WR7HRe9+vgmz7Ww4BZRhKjvnxRgHlTGYHBsHhYr21fgPteGv/aDi2
xhAGqyOj1jua8ooqpw8TviYXk6ZbxMNF7eV9KxXbAoGAasEjKaHKuFcyCICWhfoe
ifi02AwuzwvJSci1JYd43a3MbZMXHlCY6HK1t5GbG+xyo1SDRUD42hhy7s3enQwY
5HikO0fHIILwnW1ZfpPH6D2H22LcgSgXq+T+CQl/7ZyloaPfsee5aFsKFqBz1RcJ
0fm1/GTzg1FLiJYuVdWqLTUCgYAaOURHwH1xLN7S9+K22Y+coSimAg4nt8QkZT1i
oBqrmD9tFmHvO5imi92Elo+NknTZmokROnJGIyWs57iKl2FEMdERnvYzYK26UcCZ
hYZIOwRZZs3Ns4BbYg9Ww6oQSiSJ9VwzLgRz7f/ja4DzPsv3NZExEo1N2A2UdMLF
1/eXPQKBgQDSCJ1tWQYVLvjrzJBC5gute7kHf1AhMoIEqpsEvk51JXu7+xN8BMnb
zSwIPR3fSngqLJqGw+Tz5LT3iSsDNVj7EnaHoYvTrxsd2yFYtVmz2fHgnHXBjZmj
AzDn4G6VZ+F11K/sdfuo+1vfgxPendYDkjp0ZtgJc97iBq49Devv1A==
-----END RSA PRIVATE KEY-----`

// Legacy v1/v2 ciphertexts (base64 string format) for backward compat tests.
var (
	// "test" encrypted with private key made up of 0x55 repeated (pre-existing mocked key)
	legacyCiphertext55_v1 = []byte("v1.QkJCQkJCQkJCQkJCQkJCQqXA0oAR9IDzFrICL6VB_9M")
	legacyCiphertext55_v2 = []byte("v2.QkJCQkJCQkJCQkJC9X30rkaY8XO5h_ujMLmLXiPzlYA")
)

func TestPool_Encrypt(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	t.Run("encrypts plaintext successfully with existing key", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)

		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "cipherKey4", keyRef)

		// v3 binary format: starts with 0x03
		require.NotEmpty(t, ciphertext)
		require.Equal(t, byte(0x03), ciphertext[0])

		// verify roundtrip: decrypt what we just encrypted
		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})

	t.Run("encrypts plaintext successfully with new key generation", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, nil)
		remoteKey1.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare1", nil)
		remoteKey2.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare2", nil)

		createMatcher := func(key *data.CipherKey) bool {
			return key.Generation == 0 &&
				key.KeyIndex != nil &&
				*key.KeyIndex == 4 &&
				key.KeyRef == "QkJCQkJCQkJCQkJCQkJCQg" && // 0x42 repeated
				key.EncryptedShares["remoteKey1"] == "encryptedShare1" &&
				key.EncryptedShares["remoteKey2"] == "encryptedShare2"
		}
		keysTable.On("Create", mock.Anything, mock.MatchedBy(createMatcher)).Return(false, nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "QkJCQkJCQkJCQkJCQkJCQg", keyRef)
		require.Equal(t, byte(0x03), ciphertext[0])
	})

	t.Run("handles key table get error", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.Equal(t, "", keyRef)
		require.Nil(t, ciphertext)
		require.ErrorContains(t, err, "get key: mock error")
	})

	t.Run("handles key share encryption error", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, nil)
		remoteKey1.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare1", nil)
		remoteKey2.On("Encrypt", mock.Anything, att, mock.Anything).Return("", errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.Equal(t, "", keyRef)
		require.Nil(t, ciphertext)
		require.ErrorContains(t, err, "generate key: encrypt share")
		require.ErrorContains(t, err, "mock error")
	})

	t.Run("handles key creation error", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, nil)
		remoteKey1.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare1", nil)
		remoteKey2.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare2", nil)

		keysTable.On("Create", mock.Anything, mock.Anything).Return(false, errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.Equal(t, "", keyRef)
		require.Nil(t, ciphertext)
		require.ErrorContains(t, err, "create key: mock error")
	})

	t.Run("handles concurrent key creation", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey[:], 2, 2)
		require.NoError(t, err)

		keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, nil)
		remoteKey1.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare1", nil)
		remoteKey2.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare2", nil)

		keysTable.On("Create", mock.Anything, mock.Anything).Return(true, nil)
		keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)

		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.ErrorContains(t, err, "key already exists")
		require.Equal(t, "", keyRef)
		require.Nil(t, ciphertext)
	})
}

func TestPool_Decrypt(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	t.Run("decrypts v3 binary ciphertext", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		// Encrypt to get v3 ciphertext
		keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
		require.NoError(t, err)

		// Decrypt the v3 ciphertext
		keysTable.On("GetLatestByKeyRef", mock.Anything, keyRef, false).Return(cipherKey, true, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})

	t.Run("rejects v1 string ciphertext", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)

		// A well-formed AES-CBC ciphertext of "test" under this pool key.
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v1, nil)
		require.ErrorContains(t, err, "unsupported ciphertext version: 1")
		require.Nil(t, plaintext)
		keysTable.AssertNotCalled(t, "GetLatestByKeyRef", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("decrypts legacy v2 string ciphertext", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)

		// v2 legacy ciphertext (AES-GCM, base64 string format)
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})

	t.Run("decrypts successfully with 2/3 shares available", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		remoteKey3 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
					"remoteKey3": remoteKey3,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc, func(key *data.CipherKey) {
			key.EncryptedShares["remoteKey3"] = "encryptedShare3"
		})

		shares, err := shamir.Split(privateKey, 3, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)
		remoteKey3.On("Decrypt", mock.Anything, att, "encryptedShare3").Return(nil, errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})

	t.Run("handles insufficient shares", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		remoteKey3 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
					"remoteKey3": remoteKey3,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc, func(key *data.CipherKey) {
			key.EncryptedShares["remoteKey3"] = "encryptedShare3"
		})

		shares, err := shamir.Split(privateKey, 3, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(nil, errors.New("mock error"))
		remoteKey3.On("Decrypt", mock.Anything, att, "encryptedShare3").Return(nil, errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.Empty(t, plaintext)
		require.ErrorContains(t, err, "combine shares: insufficient shares: need 2, got 1")
	})

	t.Run("decrypts successfully and migrates key", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		remoteKey3 := &MockRemoteKey{}
		remoteKey4 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey3": remoteKey3,
					"remoteKey4": remoteKey4,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Once().Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Once().Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Once().Return(shares[1], nil)

		remoteKey3.On("Encrypt", mock.Anything, mock.AnythingOfType("*enclave.Attestation"), mock.Anything).Once().Return("encryptedShare3", nil)
		remoteKey4.On("Encrypt", mock.Anything, mock.AnythingOfType("*enclave.Attestation"), mock.Anything).Once().Return("encryptedShare4", nil)

		var migratedKey *data.CipherKey
		createMatcher := func(key *data.CipherKey) bool {
			return key.Generation == 1 &&
				key.KeyIndex == nil &&
				key.KeyRef == "cipherKey4" &&
				key.EncryptedShares["remoteKey3"] == "encryptedShare3" &&
				key.EncryptedShares["remoteKey4"] == "encryptedShare4" &&
				len(key.Attestation) > 0
		}
		keysTable.On("Create", mock.Anything, mock.MatchedBy(createMatcher)).Once().Return(false, nil).Run(func(args mock.Arguments) {
			migratedKey = args.Get(1).(*data.CipherKey)
		})

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))

		// Decrypt again with the migrated key
		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Once().Return(migratedKey, true, nil)
		remoteKey3.On("Decrypt", mock.Anything, att, "encryptedShare3").Once().Return(shares[0], nil)
		remoteKey4.On("Decrypt", mock.Anything, att, "encryptedShare4").Once().Return(shares[1], nil)

		plaintext, err = pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})

	t.Run("handles migration error gracefully", func(t *testing.T) {
		kms := &MockKMS{}
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		remoteKey3 := &MockRemoteKey{}
		remoteKey4 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey1": remoteKey1,
					"remoteKey2": remoteKey2,
				},
			},
			{
				PoolSize:  10,
				Threshold: 2,
				RemoteKeys: map[string]encryption.RemoteKey{
					"remoteKey3": remoteKey3,
					"remoteKey4": remoteKey4,
				},
			},
		}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() {
			if err := att.Close(); err != nil {
				t.Log("failed to close attestation", err)
			}
		}()

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
		remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

		remoteKey3.On("Encrypt", mock.Anything, mock.AnythingOfType("*enclave.Attestation"), mock.Anything).Return("encryptedShare3", nil)
		remoteKey4.On("Encrypt", mock.Anything, mock.AnythingOfType("*enclave.Attestation"), mock.Anything).Return("", errors.New("mock error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		plaintext, err := pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, "test", string(plaintext))
	})
}

func TestPool_RotateKey(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	t.Run("rotates key successfully", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() { _ = att.Close() }()

		cipherKey, _ := newCipherKey(t, enc)

		// GetLatestByKeyRef with consistentRead=true
		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(cipherKey, true, nil)
		keysTable.On("Deactivate", mock.Anything, "cipherKey4", 0, mock.AnythingOfType("time.Time"), mock.Anything).Return(nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		err = pool.RotateKey(context.Background(), att, "cipherKey4")
		require.NoError(t, err)

		keysTable.AssertCalled(t, "GetLatestByKeyRef", mock.Anything, "cipherKey4", true)
		keysTable.AssertCalled(t, "Deactivate", mock.Anything, "cipherKey4", 0, mock.AnythingOfType("time.Time"), mock.Anything)
	})

	t.Run("key not found", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() { _ = att.Close() }()

		keysTable.On("GetLatestByKeyRef", mock.Anything, "missing", true).Return(nil, false, nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		err = pool.RotateKey(context.Background(), att, "missing")
		require.Error(t, err)
		require.ErrorContains(t, err, "cipher key not found")
	})

	t.Run("get key error", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() { _ = att.Close() }()

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(nil, false, errors.New("db error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		err = pool.RotateKey(context.Background(), att, "cipherKey4")
		require.Error(t, err)
		require.ErrorContains(t, err, "get cipher key: db error")
	})

	t.Run("deactivate error", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		defer func() { _ = att.Close() }()

		cipherKey, _ := newCipherKey(t, enc)

		keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(cipherKey, true, nil)
		keysTable.On("Deactivate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(errors.New("db write error"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		err = pool.RotateKey(context.Background(), att, "cipherKey4")
		require.Error(t, err)
		require.ErrorContains(t, err, "deactivate key: db write error")
	})
}

func TestPool_CleanupUnusedKeys(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	pastQuarantine := time.Now().Add(-48 * time.Hour)

	t.Run("deletes unused keys", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		inactiveKeys := []*data.CipherKey{
			{Generation: 0, KeyRef: "unused-key-1", InactiveSince: &pastQuarantine},
			{Generation: 0, KeyRef: "unused-key-2", InactiveSince: &pastQuarantine},
		}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "unused-key-1").Return(false, nil)
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "unused-key-2").Return(false, nil)
		keysTable.On("Delete", mock.Anything, "unused-key-1", 0).Return(nil)
		keysTable.On("Delete", mock.Anything, "unused-key-2", 0).Return(nil)

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 2, deleted)

		keysTable.AssertCalled(t, "Delete", mock.Anything, "unused-key-1", 0)
		keysTable.AssertCalled(t, "Delete", mock.Anything, "unused-key-2", 0)
	})

	t.Run("skips keys still in use", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		inactiveKeys := []*data.CipherKey{
			{Generation: 0, KeyRef: "used-key", InactiveSince: &pastQuarantine},
			{Generation: 0, KeyRef: "unused-key", InactiveSince: &pastQuarantine},
		}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "used-key").Return(true, nil)
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "unused-key").Return(false, nil)
		keysTable.On("Delete", mock.Anything, "unused-key", 0).Return(nil)

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 1, deleted)

		keysTable.AssertNotCalled(t, "Delete", mock.Anything, "used-key", mock.Anything)
		keysTable.AssertCalled(t, "Delete", mock.Anything, "unused-key", 0)
	})

	t.Run("checks all data tables", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable1 := &MockEncryptedDataTable{}
		dataTable2 := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		inactiveKeys := []*data.CipherKey{
			{Generation: 0, KeyRef: "key-in-table2", InactiveSince: &pastQuarantine},
		}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable1.On("TableARN").Return("table-1")
		dataTable2.On("TableARN").Return("table-2")
		// Not in table 1, but IS in table 2
		dataTable1.On("ReferencesCipherKeyRef", mock.Anything, "key-in-table2").Return(false, nil)
		dataTable2.On("ReferencesCipherKeyRef", mock.Anything, "key-in-table2").Return(true, nil)

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable1, dataTable2}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 0, deleted)

		keysTable.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("handles pagination", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		page1Keys := []*data.CipherKey{{Generation: 0, KeyRef: "key-page1", InactiveSince: &pastQuarantine}}
		page2Keys := []*data.CipherKey{{Generation: 0, KeyRef: "key-page2", InactiveSince: &pastQuarantine}}
		cursor := "cursor-1"

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(page1Keys, &cursor, nil)
		keysTable.On("ScanInactive", mock.Anything, &cursor).Return(page2Keys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "key-page1").Return(false, nil)
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "key-page2").Return(false, nil)
		keysTable.On("Delete", mock.Anything, "key-page1", 0).Return(nil)
		keysTable.On("Delete", mock.Anything, "key-page2", 0).Return(nil)

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 2, deleted)
	})

	t.Run("no inactive keys", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(nil, nil, nil)

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 0, deleted)
	})

	t.Run("scan error", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(nil, nil, errors.New("scan failed"))

		pool := encryption.NewPool(enc, configs, keysTable, nil, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.Error(t, err)
		require.ErrorContains(t, err, "list generation key refs: scan failed")
		require.Equal(t, 0, deleted)
	})

	t.Run("reference check error", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		inactiveKeys := []*data.CipherKey{{Generation: 0, KeyRef: "some-key", InactiveSince: &pastQuarantine}}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "some-key").Return(false, errors.New("query failed"))

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.Error(t, err)
		require.ErrorContains(t, err, "count by key ref in table")
		require.ErrorContains(t, err, "query failed")
		require.Equal(t, 0, deleted)
	})

	t.Run("delete error", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		inactiveKeys := []*data.CipherKey{{Generation: 0, KeyRef: "some-key", InactiveSince: &pastQuarantine}}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "some-key").Return(false, nil)
		keysTable.On("Delete", mock.Anything, "some-key", 0).Return(errors.New("delete failed"))

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.Error(t, err)
		require.ErrorContains(t, err, "delete cipher key by ref")
		require.ErrorContains(t, err, "delete failed")
		require.Equal(t, 0, deleted)
	})

	t.Run("skips keys still in quarantine", func(t *testing.T) {
		kms := &MockKMS{}
		keysTable := &MockKeysTable{}
		dataTable := &MockEncryptedDataTable{}

		random := &constantReader{value: 0x42}
		enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kms, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{PoolSize: 10, Threshold: 2, RemoteKeys: map[string]encryption.RemoteKey{}}}

		recentlyRotated := time.Now().Add(-1 * time.Hour)
		inactiveKeys := []*data.CipherKey{
			{Generation: 0, KeyRef: "recent-key", InactiveSince: &recentlyRotated},
			{Generation: 0, KeyRef: "old-key", InactiveSince: &pastQuarantine},
		}

		keysTable.On("ScanInactive", mock.Anything, (*string)(nil)).Return(inactiveKeys, nil, nil)
		dataTable.On("TableARN").Return("table-1")
		dataTable.On("ReferencesCipherKeyRef", mock.Anything, "old-key").Return(false, nil)
		keysTable.On("Delete", mock.Anything, "old-key", 0).Return(nil)

		pool := encryption.NewPool(enc, configs, keysTable, []encryption.EncryptedDataTable{dataTable}, nil)
		deleted, err := pool.CleanupUnusedKeys(context.Background())
		require.NoError(t, err)
		require.Equal(t, 1, deleted)

		keysTable.AssertNotCalled(t, "Delete", mock.Anything, "recent-key", mock.Anything)
		keysTable.AssertCalled(t, "Delete", mock.Anything, "old-key", 0)
	})
}

func TestPool_DecryptCacheHit(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	// Encrypt to get a ciphertext (this also populates the cache via Encrypt path).
	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	callsAfterEncrypt := len(remoteKey1.Calls)

	// Decrypt — cache hit from Encrypt's put. No additional KMS calls.
	plaintext, err := pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))
	require.Equal(t, callsAfterEncrypt, len(remoteKey1.Calls), "Decrypt should hit cache populated by Encrypt")

	// Second Decrypt — still a cache hit.
	plaintext, err = pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))
	require.Equal(t, callsAfterEncrypt, len(remoteKey1.Calls), "repeated Decrypt should hit cache")
}

// TestPool_DecryptPopulatesCache verifies the Decrypt path itself populates the
// cache (via fetchDEK), independent of Encrypt.
func TestPool_DecryptPopulatesCache(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	// Encrypt WITHOUT cache to get a ciphertext.
	poolNoCache := encryption.NewPool(enc, configs, keysTable, nil, nil)
	keyRef, ciphertext, err := poolNoCache.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	// Create a NEW pool with cache — cache is cold.
	poolWithCache := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	// First Decrypt — cache miss, calls KMS.
	plaintext, err := poolWithCache.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))

	callsAfterFirst := len(remoteKey1.Calls)
	require.Greater(t, callsAfterFirst, 0, "first Decrypt should have called KMS")

	// Second Decrypt — cache hit from fetchDEK's put. No additional KMS calls.
	plaintext, err = poolWithCache.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))
	require.Equal(t, callsAfterFirst, len(remoteKey1.Calls), "second Decrypt should hit cache populated by fetchDEK")
}

func TestPool_EncryptCacheHit(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	// First encrypt — cache miss, calls KMS Decrypt to combine shares.
	_, _, err = pool.Encrypt(context.Background(), att, []byte("test1"), []byte("aad"))
	require.NoError(t, err)

	decrypt1Calls := len(remoteKey1.Calls)

	// Second encrypt — same key index (deterministic random), should be a cache hit.
	_, _, err = pool.Encrypt(context.Background(), att, []byte("test2"), []byte("aad"))
	require.NoError(t, err)

	require.Equal(t, decrypt1Calls, len(remoteKey1.Calls), "expected no additional KMS calls on encrypt cache hit")
}

func TestPool_RotateInvalidatesCache(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(cipherKey, true, nil)
	keysTable.On("Deactivate", mock.Anything, "cipherKey4", 0, mock.AnythingOfType("time.Time"), mock.Anything).Return(nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	// Encrypt to get ciphertext + populate cache.
	keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	// Decrypt — should be cache hit.
	plaintext, err := pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))

	callsBefore := len(remoteKey1.Calls)

	// Rotate — should invalidate cache.
	err = pool.RotateKey(context.Background(), att, "cipherKey4")
	require.NoError(t, err)

	// Decrypt again — should be cache miss, hitting KMS again.
	plaintext, err = pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))

	require.Greater(t, len(remoteKey1.Calls), callsBefore, "expected additional KMS calls after cache invalidation")
}

func TestPool_NoCacheByDefault(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	// No WithCache option.
	pool := encryption.NewPool(enc, configs, keysTable, nil, nil)

	keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	// First decrypt.
	_, err = pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	callsAfterFirst := len(remoteKey1.Calls)

	// Second decrypt — no cache, so KMS is called again.
	_, err = pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)

	require.Greater(t, len(remoteKey1.Calls), callsAfterFirst, "without cache, every decrypt should call KMS")
}

func TestPool_DecryptSingleflight(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	// First, encrypt to get a ciphertext.
	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	_, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	// Clear mock call history so we count only decrypt-path calls.
	remoteKey1.Calls = nil
	remoteKey2.Calls = nil
	remoteKey1.ExpectedCalls = nil
	remoteKey2.ExpectedCalls = nil

	const N = 10

	// Hold the load until every caller is inside Decrypt. The cache stays empty
	// while it blocks, so a caller can only avoid its own load by coalescing.
	started := make(chan struct{}, N)
	release := make(chan struct{})
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").
		Run(func(mock.Arguments) {
			started <- struct{}{}
			<-release
		}).Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	// Invalidate cache so all goroutines start with a cold cache.
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(cipherKey, true, nil)
	keysTable.On("Deactivate", mock.Anything, "cipherKey4", 0, mock.AnythingOfType("time.Time"), mock.Anything).Return(nil)
	err = pool.RotateKey(context.Background(), att, "cipherKey4")
	require.NoError(t, err)

	var entered, wg sync.WaitGroup
	entered.Add(N)
	errs := make([]error, N)
	results := make([]string, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			entered.Done()
			pt, err := pool.Decrypt(context.Background(), att, "cipherKey4", ciphertext, []byte("aad"))
			errs[idx] = err
			if pt != nil {
				results[idx] = string(pt)
			}
		}(i)
	}

	<-started
	entered.Wait()
	close(release)
	wg.Wait()

	for i := 0; i < N; i++ {
		require.NoError(t, errs[i], "goroutine %d failed", i)
		require.Equal(t, "test", results[i], "goroutine %d got wrong result", i)
	}

	decryptCalls := len(remoteKey1.Calls)
	require.Equal(t, 1, decryptCalls, "singleflight should deduplicate concurrent fetches (got %d calls to remoteKey1)", decryptCalls)
}

func TestPool_DecryptSurvivesLeaderCancellation(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	cipherKey, privateKey := newCipherKey(t, enc)
	shares, err := shamir.Split(privateKey, 2, 2)
	require.NoError(t, err)

	keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKey, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	_, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)

	remoteKey1.Calls, remoteKey1.ExpectedCalls = nil, nil
	remoteKey2.Calls, remoteKey2.ExpectedCalls = nil, nil

	// Hold the load until the leader has given up, so the follower is provably
	// waiting on a load started from a context that is already cancelled.
	leaderGone := make(chan struct{})
	loadStarted := make(chan struct{}, 2)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").
		Run(func(mock.Arguments) {
			loadStarted <- struct{}{}
			<-leaderGone
		}).Return(shares[0], nil)
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(shares[1], nil)

	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", true).Return(cipherKey, true, nil)
	keysTable.On("Deactivate", mock.Anything, "cipherKey4", 0, mock.AnythingOfType("time.Time"), mock.Anything).Return(nil)
	require.NoError(t, pool.RotateKey(context.Background(), att, "cipherKey4"))

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_, _ = pool.Decrypt(leaderCtx, att, "cipherKey4", ciphertext, []byte("aad"))
	}()

	// The leader owns the load once its share decrypt is in flight.
	<-loadStarted

	followerDone := make(chan error, 1)
	var plaintext []byte
	go func() {
		pt, err := pool.Decrypt(context.Background(), att, "cipherKey4", ciphertext, []byte("aad"))
		plaintext = pt
		followerDone <- err
	}()

	cancelLeader()
	<-leaderDone
	close(leaderGone)

	require.NoError(t, <-followerDone, "a cancelled leader must not fail the coalesced load")
	require.Equal(t, "test", string(plaintext))
}

func TestPool_EncryptNewKeyPopulatesCache(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	// Key does not exist — GenerateKey will be called.
	keysTable.On("Get", mock.Anything, 0, 4).Return(nil, false, nil).Once()
	remoteKey1.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare1", nil)
	remoteKey2.On("Encrypt", mock.Anything, att, mock.Anything).Return("encryptedShare2", nil)
	keysTable.On("Create", mock.Anything, mock.Anything).Return(false, nil)

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	// First Encrypt — GenerateKey creates key and caches DEK.
	keyRef, ciphertext, err := pool.Encrypt(context.Background(), att, []byte("test"), []byte("aad"))
	require.NoError(t, err)
	require.NotEmpty(t, keyRef)

	// Decrypt should hit cache — no KMS Decrypt calls needed.
	cipherKey := &data.CipherKey{
		Generation: 0,
		KeyIndex:   intPtr(4),
		KeyRef:     keyRef,
		EncryptedShares: map[string]string{
			"remoteKey1": "encryptedShare1",
			"remoteKey2": "encryptedShare2",
		},
		CreatedAt: time.Now(),
	}
	hash, err := cipherKey.Hash()
	require.NoError(t, err)
	cipherKeyAtt, err := enc.GetAttestation(context.Background(), nil, hash)
	require.NoError(t, err)
	cipherKey.Attestation = cipherKeyAtt.Document()
	_ = cipherKeyAtt.Close()

	keysTable.On("GetLatestByKeyRef", mock.Anything, keyRef, false).Return(cipherKey, true, nil)

	// RemoteKey.Decrypt should NOT be called — DEK is cached from GenerateKey.
	plaintext, err := pool.Decrypt(context.Background(), att, keyRef, ciphertext, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, "test", string(plaintext))

	remoteKey1.AssertNotCalled(t, "Decrypt", mock.Anything, mock.Anything, mock.Anything)
	remoteKey2.AssertNotCalled(t, "Decrypt", mock.Anything, mock.Anything, mock.Anything)
}

func TestPool_MultipleKeyRefs(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	kmsClient := &MockKMS{}
	remoteKey1 := &MockRemoteKey{}
	remoteKey2 := &MockRemoteKey{}
	keysTable := &MockKeysTable{}

	random := &constantReader{value: 0x42}
	enc, err := enclave.New(context.Background(), enclave.DummyProvider(random), kmsClient, privKey)
	require.NoError(t, err)

	configs := []*encryption.Config{
		{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		},
	}

	att, err := enc.GetAttestation(context.Background(), nil, nil)
	require.NoError(t, err)
	defer func() { _ = att.Close() }()

	// Create two distinct cipher keys.
	cipherKeyA, privateKeyA := newCipherKey(t, enc)
	cipherKeyB, privateKeyB := newCipherKey(t, enc, func(key *data.CipherKey) {
		key.KeyRef = "cipherKeyB"
	})

	sharesA, err := shamir.Split(privateKeyA, 2, 2)
	require.NoError(t, err)
	sharesB, err := shamir.Split(privateKeyB, 2, 2)
	require.NoError(t, err)

	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKey4", false).Return(cipherKeyA, true, nil)
	keysTable.On("GetLatestByKeyRef", mock.Anything, "cipherKeyB", false).Return(cipherKeyB, true, nil)
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(sharesA[0], nil).Once()
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(sharesA[1], nil).Once()

	pool := encryption.NewPool(enc, configs, keysTable, nil, nil,
		encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

	// Decrypt keyA — cache miss, populates cache for keyA.
	_, err = pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
	require.NoError(t, err)

	// Decrypt keyA again — cache hit, no KMS.
	callsAfterA := len(remoteKey1.Calls)
	_, err = pool.Decrypt(context.Background(), att, "cipherKey4", legacyCiphertext55_v2, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, callsAfterA, len(remoteKey1.Calls), "keyA should be a cache hit")

	// Decrypt keyB — cache miss for keyB (keyA cached, keyB not).
	remoteKey1.On("Decrypt", mock.Anything, att, "encryptedShare1").Return(sharesB[0], nil).Once()
	remoteKey2.On("Decrypt", mock.Anything, att, "encryptedShare2").Return(sharesB[1], nil).Once()
	_, err = pool.Decrypt(context.Background(), att, "cipherKeyB", legacyCiphertext55_v2, []byte("aad"))
	require.NoError(t, err)
	require.Greater(t, len(remoteKey1.Calls), callsAfterA, "keyB should be a cache miss")

	// Decrypt keyB again — now a cache hit.
	callsAfterB := len(remoteKey1.Calls)
	_, err = pool.Decrypt(context.Background(), att, "cipherKeyB", legacyCiphertext55_v2, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, callsAfterB, len(remoteKey1.Calls), "keyB should now be a cache hit")
}

func intPtr(v int) *int { return &v }

// A cache hit must not let an unverified cipher key row through: the row's
// KeyRef selects which DEK encrypts the data, so its attestation is checked on
// every Encrypt, hit or miss.
func TestPool_EncryptVerifiesKeyOnCacheHit(t *testing.T) {
	block, _ := pem.Decode([]byte(dummyPrivKey))
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	newPool := func(opts ...encryption.PoolOption) (*encryption.Pool, *enclave.Attestation) {
		remoteKey1 := &MockRemoteKey{}
		remoteKey2 := &MockRemoteKey{}
		keysTable := &MockKeysTable{}

		enc, err := enclave.New(context.Background(), enclave.DummyProvider(&constantReader{value: 0x42}), &MockKMS{}, privKey)
		require.NoError(t, err)

		configs := []*encryption.Config{{
			PoolSize:  10,
			Threshold: 2,
			RemoteKeys: map[string]encryption.RemoteKey{
				"remoteKey1": remoteKey1,
				"remoteKey2": remoteKey2,
			},
		}}

		att, err := enc.GetAttestation(context.Background(), nil, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = att.Close() })

		cipherKey, privateKey := newCipherKey(t, enc)
		shares, err := shamir.Split(privateKey, 2, 2)
		require.NoError(t, err)

		// Same KeyRef, attacker-swapped shares. The stored attestation commits
		// to the original content, so VerifyKey must reject it.
		tampered := *cipherKey
		tampered.EncryptedShares = map[string]string{
			"remoteKey1": "attackerShare1",
			"remoteKey2": "attackerShare2",
		}

		remoteKey1.On("Decrypt", mock.Anything, mock.Anything, "encryptedShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, mock.Anything, "encryptedShare2").Return(shares[1], nil)
		remoteKey1.On("Decrypt", mock.Anything, mock.Anything, "attackerShare1").Return(shares[0], nil)
		remoteKey2.On("Decrypt", mock.Anything, mock.Anything, "attackerShare2").Return(shares[1], nil)

		keysTable.On("Get", mock.Anything, 0, 4).Return(cipherKey, true, nil).Once()
		keysTable.On("Get", mock.Anything, 0, 4).Return(&tampered, true, nil)

		return encryption.NewPool(enc, configs, keysTable, nil, nil, opts...), att
	}

	t.Run("without cache", func(t *testing.T) {
		pool, att := newPool()

		_, _, err := pool.Encrypt(context.Background(), att, []byte("first"), []byte("aad"))
		require.NoError(t, err)

		_, _, err = pool.Encrypt(context.Background(), att, []byte("second"), []byte("aad"))
		require.ErrorContains(t, err, "verify key")
	})

	t.Run("with cache", func(t *testing.T) {
		pool, att := newPool(encryption.WithCache(encryption.CacheConfig{MaxSize: 10, TTL: time.Minute}))

		_, _, err := pool.Encrypt(context.Background(), att, []byte("first"), []byte("aad"))
		require.NoError(t, err)

		_, _, err = pool.Encrypt(context.Background(), att, []byte("second"), []byte("aad"))
		require.ErrorContains(t, err, "verify key")
	})
}
