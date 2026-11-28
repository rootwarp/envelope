//go:build envelope_tamper

package test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/rootwarp/envelope/internal/erasure"
	"github.com/rootwarp/envelope/internal/key"
	"github.com/rootwarp/envelope/internal/manifest"
)

// The variables of TestTamperPayload: the source set and the new copy.
const (
	tamperInEnv  = "ENVELOPE_TAMPER_IN"
	tamperOutEnv = "ENVELOPE_TAMPER_OUT"
)

// TestTamperPayload is a helper of scripts/interop.sh verify. Only a build
// with -tags envelope_tamper has it. The source is the v1 set in
// $ENVELOPE_TAMPER_IN/shards with the identity $ENVELOPE_TAMPER_IN/id.txt.
// The helper writes a new copy to $ENVELOPE_TAMPER_OUT/shards. In the
// copy, one byte of the first payload chunk is changed, and the manifest is
// sealed again with the digest of the changed shard. Thus each shard
// matches the manifest, and the payload fails its authentication. The
// helper never changes the source. The copy appears by rename only when it
// is complete, so a failure leaves no copy.
func TestTamperPayload(t *testing.T) {
	in, out := os.Getenv(tamperInEnv), os.Getenv(tamperOutEnv)
	if in == "" || out == "" {
		t.Skip(tamperInEnv + " and " + tamperOutEnv + " are not set; scripts/interop.sh verify sets them")
	}
	if err := tamperPayload(in, out); err != nil {
		t.Fatal(err)
	}
}

// x25519Sealer encrypts a manifest body to one X25519 recipient.
type x25519Sealer struct {
	recipient age.Recipient
}

func (s x25519Sealer) EncryptBytes(plaintext []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, s.recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// recipientOf gives the recipient of the one X25519 identity in path. No
// error holds a part of the identity line.
func recipientOf(path string) (age.Recipient, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil || len(ids) != 1 {
		return nil, errors.New("the identity file has not exactly one identity")
	}
	id, ok := ids[0].(*age.X25519Identity)
	if !ok {
		return nil, errors.New("the identity is not an X25519 identity")
	}
	return id.Recipient(), nil
}

// tamperPayload writes the tampered copy of the set in in to out. out must
// not exist.
func tamperPayload(in, out string) error {
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the copy %s exists or cannot be checked: %v", out, err)
	}
	shards, err := tamperedShards(in)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".tamper-")
	if err != nil {
		return err
	}
	if err := writeShards(filepath.Join(tmp, "shards"), shards); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, out); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	return nil
}

// writeShards writes each file of shards, by name, into the new directory
// dir.
func writeShards(dir string, shards map[string][]byte) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for name, data := range shards {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// tamperedShards reads the set in in/shards and gives each file of the
// tampered copy, by name: the shards with one changed byte and the sealed
// manifest.
func tamperedShards(in string) (map[string][]byte, error) {
	idPath := filepath.Join(in, "id.txt")
	shards := filepath.Join(in, "shards")
	f, err := key.ReadIdentityFile(idPath)
	if err != nil {
		return nil, err
	}
	defer f.Zero()
	set, err := key.LoadFiles([]*key.IdentityFile{f}, nil)
	if err != nil {
		return nil, err
	}
	recipient, err := recipientOf(idPath)
	if err != nil {
		return nil, err
	}

	blob, err := os.ReadFile(filepath.Join(shards, "manifest.age"))
	if err != nil {
		return nil, err
	}
	mk := set.ManifestKeys()
	m, err := manifest.Open(blob, mk, mk)
	if err != nil {
		return nil, err
	}
	macKey, err := mk.KeyFor(manifest.Version, manifest.MACSourceScalar)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)

	files := make(map[string][]byte, m.N+1)
	data := make([][]byte, m.N)
	for i := range data {
		name := fmt.Sprintf("shard-%02d", i)
		b, err := os.ReadFile(filepath.Join(shards, name))
		if err != nil {
			return nil, err
		}
		data[i] = b
		files[name] = b
	}
	// The ciphertext is the data shards in index order, to CiphertextLen.
	var ct []byte
	for _, b := range data[:m.K] {
		ct = append(ct, b...)
	}
	if int64(len(ct)) < m.CiphertextLen {
		return nil, errors.New("the data shards are shorter than the ciphertext")
	}
	ct = ct[:m.CiphertextLen]
	macLine := bytes.Index(ct, []byte("\n--- "))
	if macLine < 0 {
		return nil, errors.New("no age header MAC line in the ciphertext")
	}
	end := bytes.IndexByte(ct[macLine+1:], '\n')
	if end < 0 {
		return nil, errors.New("the age header MAC line does not end")
	}
	// The payload starts with a nonce of 16 bytes. The byte after it is in
	// the first chunk.
	at := int64(macLine+1+end+1) + 16 + 1
	if at >= m.CiphertextLen {
		return nil, errors.New("the payload has no chunk byte to change")
	}
	index, offset := at/m.StripeLen, at%m.StripeLen
	data[index][offset] ^= 0x01

	fields := m.Fields()
	fields.Digests[index] = erasure.Digest(data[index])
	sealed, err := manifest.Seal(fields, macKey, x25519Sealer{recipient})
	if err != nil {
		return nil, err
	}
	files["manifest.age"] = sealed
	return files, nil
}
