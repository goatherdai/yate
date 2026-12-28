package yateproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// DeltaMACDomain domain-separates yate sealed-artifact HMAC tags from other
// HMAC uses of a session key.
const DeltaMACDomain = "yate-sealed-delta-v1\x00"

// CanonicalDeltaDigest computes the SHA-256 digest binding a SealedDelta's
// base/post tokens, image digests and entries. Entries are sorted by path and
// op in a copy first, so map/slice order on either side cannot change the
// digest for the same logical delta. The delta's own Digest and Signature
// fields are excluded from the hash.
func CanonicalDeltaDigest(d *SealedDelta) string {
	if d == nil {
		return ""
	}
	entries := append([]DeltaEntryCopy(nil), copyEntries(d.Entries)...)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Op < entries[j].Op
	})
	h := sha256.New()
	h.Write([]byte(d.GetBase().GetDigest()))
	h.Write([]byte{0})
	h.Write([]byte(d.GetPost().GetDigest()))
	h.Write([]byte{0})
	h.Write([]byte(d.GetBaseImageDigest()))
	h.Write([]byte{0})
	h.Write([]byte(d.GetPostImageDigest()))
	h.Write([]byte{0})
	for _, e := range entries {
		fmt.Fprintf(h, "%d\x00%s\x00%d\x00", e.Op, e.Path, e.Mode)
		h.Write(e.Data)
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

type DeltaEntryCopy struct {
	Op   uint32
	Path string
	Data []byte
	Mode uint32
}

func copyEntries(in []*DeltaEntry) []DeltaEntryCopy {
	out := make([]DeltaEntryCopy, 0, len(in))
	for _, e := range in {
		if e == nil {
			continue
		}
		out = append(out, DeltaEntryCopy{
			Op:   uint32(e.Op),
			Path: e.Path,
			Data: append([]byte(nil), e.Data...),
			Mode: e.Mode,
		})
	}
	return out
}

// SealDelta sets d.Digest and signs it with the session MAC key. It returns an
// error if key is shorter than 32 bytes (refusing weak HMAC keys).
func SealDelta(key []byte, d *SealedDelta) error {
	if len(key) < 32 {
		return fmt.Errorf("session MAC key must be at least 32 bytes, got %d", len(key))
	}
	if d == nil {
		return fmt.Errorf("nil sealed delta")
	}
	d.Digest = CanonicalDeltaDigest(d)
	d.Signature = signDeltaMAC(key, d.Digest)
	return nil
}

// VerifySealedDelta checks both the content digest binding and the HMAC
// signature using the session MAC key. It fails closed on any mismatch or on
// an unsigned/short-key delta.
func VerifySealedDelta(key []byte, d *SealedDelta) error {
	if len(key) < 32 {
		return fmt.Errorf("missing or invalid session MAC key")
	}
	if d == nil {
		return fmt.Errorf("missing sealed delta")
	}
	wantDigest := CanonicalDeltaDigest(d)
	if d.GetDigest() != wantDigest {
		return fmt.Errorf("sealed delta digest mismatch (content does not match claimed digest)")
	}
	wantSig := signDeltaMAC(key, d.Digest)
	if !hmac.Equal([]byte(wantSig), []byte(d.GetSignature())) {
		return fmt.Errorf("sealed delta signature verification failed")
	}
	return nil
}

func signDeltaMAC(key []byte, digest string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(DeltaMACDomain))
	mac.Write(bytes.TrimSpace([]byte(digest)))
	return hex.EncodeToString(mac.Sum(nil))
}
