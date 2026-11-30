package backup

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/crypto/scrypt"
)

const (
	sealMagic     = "DABKSEAL1\n"
	sealChunkSize = 64 * 1024
	noncePrefix   = 7
	saltBytes     = 32
	minPassphrase = 16

	// Fixed scrypt cost. The manifest records these values and a restore
	// refuses any other, so a tampered manifest cannot select a weaker or
	// ruinously expensive derivation.
	scryptN = 1 << 15
	scryptR = 8
	scryptP = 1
)

// KDF names the passphrase derivation recorded in the manifest.
type KDF struct {
	Name string `json:"name"`
	N    int    `json:"n"`
	R    int    `json:"r"`
	P    int    `json:"p"`
	Salt string `json:"salt"`
}

type keySet struct {
	enc []byte
	mac []byte
}

func newKDF() (KDF, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return KDF{}, fmt.Errorf("generate backup salt: %w", err)
	}
	return KDF{Name: "scrypt", N: scryptN, R: scryptR, P: scryptP, Salt: hex.EncodeToString(salt)}, nil
}

// readPassphrase loads the backup passphrase from a file. It is never taken
// from an argument or the environment, where other local users could read it.
func readPassphrase(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("a passphrase file is required: backups are always encrypted")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("passphrase file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("passphrase file %s must not be readable by group or others (use mode 0600)", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	passphrase := bytes.TrimRight(raw, "\r\n")
	if len(passphrase) < minPassphrase {
		return nil, fmt.Errorf("passphrase must be at least %d bytes", minPassphrase)
	}
	return passphrase, nil
}

func deriveKeys(passphrase []byte, kdf KDF) (keySet, error) {
	if kdf.Name != "scrypt" || kdf.N != scryptN || kdf.R != scryptR || kdf.P != scryptP {
		return keySet{}, errors.New("manifest names an unsupported key derivation")
	}
	salt, err := hex.DecodeString(kdf.Salt)
	if err != nil || len(salt) != saltBytes {
		return keySet{}, errors.New("manifest salt is malformed")
	}
	derived, err := scrypt.Key(passphrase, salt, kdf.N, kdf.R, kdf.P, 64)
	if err != nil {
		return keySet{}, fmt.Errorf("derive backup keys: %w", err)
	}
	return keySet{enc: derived[:32], mac: derived[32:]}, nil
}

func (k keySet) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.enc)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (k keySet) sign(data []byte) string {
	mac := hmac.New(sha256.New, k.mac)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func (k keySet) verify(data []byte, signature string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, k.mac)
	mac.Write(data)
	return hmac.Equal(mac.Sum(nil), want)
}

func chunkNonce(prefix []byte, counter uint32, last bool) []byte {
	nonce := make([]byte, 12)
	copy(nonce, prefix)
	binary.BigEndian.PutUint32(nonce[noncePrefix:], counter)
	if last {
		nonce[11] = 1
	}
	return nonce
}

// sealWriter encrypts a stream in authenticated chunks. The final chunk is
// flagged, so truncation, reordering and extension all fail authentication.
type sealWriter struct {
	out     io.Writer
	aead    cipher.AEAD
	label   []byte
	prefix  []byte
	counter uint32
	buf     []byte
	err     error
}

func newSealWriter(out io.Writer, aead cipher.AEAD, label string) (*sealWriter, error) {
	prefix := make([]byte, noncePrefix)
	if _, err := rand.Read(prefix); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	if _, err := io.WriteString(out, sealMagic); err != nil {
		return nil, err
	}
	if _, err := out.Write(prefix); err != nil {
		return nil, err
	}
	return &sealWriter{out: out, aead: aead, label: []byte(label), prefix: prefix}, nil
}

func (s *sealWriter) seal(plain []byte, last bool) error {
	if s.counter == ^uint32(0) {
		return errors.New("component too large to seal")
	}
	sealed := s.aead.Seal(nil, chunkNonce(s.prefix, s.counter, last), plain, s.label)
	s.counter++
	_, err := s.out.Write(sealed)
	return err
}

func (s *sealWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	s.buf = append(s.buf, p...)
	for len(s.buf) > sealChunkSize {
		if s.err = s.seal(s.buf[:sealChunkSize], false); s.err != nil {
			return 0, s.err
		}
		s.buf = append(s.buf[:0], s.buf[sealChunkSize:]...)
	}
	return len(p), nil
}

// Close writes the final chunk. It must be called exactly once.
func (s *sealWriter) Close() error {
	if s.err != nil {
		return s.err
	}
	s.err = s.seal(s.buf, true)
	return s.err
}

var errSealAuth = errors.New("authentication failed: wrong passphrase, corrupted data, or a truncated or substituted component")

// openSealed decrypts a component into out and returns the number of plaintext
// bytes. Output is written only after its chunk authenticates, but earlier
// chunks have already been delivered when a later one fails, so callers must
// treat any error as fatal and discard what they received.
func openSealed(in io.Reader, aead cipher.AEAD, label string, out io.Writer) (int64, error) {
	reader := bufio.NewReaderSize(in, sealChunkSize+aead.Overhead()+1)
	header := make([]byte, len(sealMagic)+noncePrefix)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, fmt.Errorf("component %s is truncated: %w", label, err)
	}
	if string(header[:len(sealMagic)]) != sealMagic {
		return 0, fmt.Errorf("component %s is not a sealed backup component", label)
	}
	prefix := header[len(sealMagic):]
	chunk := make([]byte, sealChunkSize+aead.Overhead())
	var counter uint32
	var total int64
	for {
		n, err := io.ReadFull(reader, chunk)
		last := false
		switch {
		case err == nil:
			if _, peekErr := reader.Peek(1); peekErr == io.EOF {
				last = true
			} else if peekErr != nil {
				return total, fmt.Errorf("read component %s: %w", label, peekErr)
			}
		case errors.Is(err, io.ErrUnexpectedEOF):
			last = true
		case errors.Is(err, io.EOF):
			return total, fmt.Errorf("component %s is truncated: no final chunk", label)
		default:
			return total, fmt.Errorf("read component %s: %w", label, err)
		}
		plain, openErr := aead.Open(nil, chunkNonce(prefix, counter, last), chunk[:n], []byte(label))
		if openErr != nil {
			return total, fmt.Errorf("component %s: %w", label, errSealAuth)
		}
		counter++
		if _, err := out.Write(plain); err != nil {
			return total, err
		}
		total += int64(len(plain))
		if last {
			return total, nil
		}
	}
}
