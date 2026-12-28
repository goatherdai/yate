package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

const auditChainDomain = "yate-audit-chain-v1"

// AuditExportSummary summarizes a reproducible audit export.
type AuditExportSummary struct {
	Count      int    `json:"count"`
	ChainRoot  string `json:"chain_root"`
	FileSHA256 string `json:"file_sha256"`
}

type auditExportRecord struct {
	AuditEvent
	ChainHash string `json:"chain_hash"`
}

// ExportAudit reads raw JSONL audit records and writes a canonical, sorted,
// hash-chained JSONL export. Sorting by (time, session_id, method) and hashing
// with a deterministic domain-separated chain means exporting the same log
// twice produces byte-identical output and an identical chain root. Malformed
// lines fail the export closed rather than being silently dropped.
func ExportAudit(src io.Reader, dst io.Writer) (AuditExportSummary, error) {
	events, err := readAuditEvents(src)
	if err != nil {
		return AuditExportSummary{}, err
	}
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		if a.Time != b.Time {
			return a.Time < b.Time
		}
		if a.SessionID != b.SessionID {
			return a.SessionID < b.SessionID
		}
		return a.Method < b.Method
	})

	var buf bytes.Buffer
	chain := sha256.Sum256([]byte(auditChainDomain))
	for _, ev := range events {
		evJSON, err := json.Marshal(ev)
		if err != nil {
			return AuditExportSummary{}, err
		}
		h := sha256.New()
		h.Write(chain[:])
		h.Write([]byte{0})
		h.Write(evJSON)
		sum := h.Sum(nil)
		chain = [32]byte{}
		copy(chain[:], sum)
		rec := auditExportRecord{AuditEvent: ev, ChainHash: hex.EncodeToString(sum)}
		line, err := json.Marshal(rec)
		if err != nil {
			return AuditExportSummary{}, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	n, err := dst.Write(buf.Bytes())
	if err != nil {
		return AuditExportSummary{}, err
	}
	if n != buf.Len() {
		return AuditExportSummary{}, io.ErrShortWrite
	}
	fileSum := sha256.Sum256(buf.Bytes())
	return AuditExportSummary{
		Count:      len(events),
		ChainRoot:  hex.EncodeToString(chain[:]),
		FileSHA256: hex.EncodeToString(fileSum[:]),
	}, nil
}

// VerifyAuditExport re-checks every chain link and returns the summary of a
// valid export. Any modified, dropped, duplicated or reordered record fails.
func VerifyAuditExport(src io.Reader) (AuditExportSummary, error) {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	chain := sha256.Sum256([]byte(auditChainDomain))
	count := 0
	var fileBuf bytes.Buffer
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		fileBuf.Write(line)
		fileBuf.WriteByte('\n')
		var rec auditExportRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return AuditExportSummary{}, fmt.Errorf("export line %d invalid JSON: %w", count+1, err)
		}
		evJSON, err := json.Marshal(rec.AuditEvent)
		if err != nil {
			return AuditExportSummary{}, err
		}
		h := sha256.New()
		h.Write(chain[:])
		h.Write([]byte{0})
		h.Write(evJSON)
		sum := h.Sum(nil)
		if !strings.EqualFold(hex.EncodeToString(sum), rec.ChainHash) {
			return AuditExportSummary{}, fmt.Errorf("audit export chain broken at record %d", count+1)
		}
		copy(chain[:], sum)
		count++
	}
	if err := sc.Err(); err != nil {
		return AuditExportSummary{}, err
	}
	fileSum := sha256.Sum256(fileBuf.Bytes())
	return AuditExportSummary{
		Count:      count,
		ChainRoot:  hex.EncodeToString(chain[:]),
		FileSHA256: hex.EncodeToString(fileSum[:]),
	}, nil
}

func readAuditEvents(src io.Reader) ([]AuditEvent, error) {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var out []AuditEvent
	lineNo := 0
	for sc.Scan() {
		lineNo++
		trim := bytes.TrimSpace(sc.Bytes())
		if len(trim) == 0 {
			continue
		}
		var ev AuditEvent
		dec := json.NewDecoder(bytes.NewReader(trim))
		if err := dec.Decode(&ev); err != nil {
			return nil, fmt.Errorf("audit log line %d invalid: %w", lineNo, err)
		}
		if ev.Method == "" || ev.Outcome == "" || ev.Time == "" {
			return nil, fmt.Errorf("audit log line %d missing required fields (time, method, outcome)", lineNo)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
