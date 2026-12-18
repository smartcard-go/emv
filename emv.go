// Package emv implements a strictly read-only EMV (ISO/IEC 7816-4 / EMVCo)
// payment card inspector for contact and contactless cards.
//
// It never sends VERIFY (PIN) or GENERATE AC (cryptogram) commands.
// GET PROCESSING OPTIONS (GPO) is disabled by default because some cards
// increment their internal Application Transaction Counter (ATC) on GPO;
// enable it with InspectOptions.AllowGPO to read the card's AFL records.
package emv

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// Payment System Environment names.
var (
	AIDPSE  = []byte("1PAY.SYS.DDF01") // Contact
	AIDPPSE = []byte("2PAY.SYS.DDF01") // Contactless
)

// KnownAID describes a common payment scheme AID used when PSE/PPSE is absent.
type KnownAID struct {
	AID  string
	Name string
}

// WellKnownAIDs lists standard EMV payment application identifiers.
var WellKnownAIDs = []KnownAID{
	{"A00000002501", "American Express"},
	{"A000000025010801", "American Express (AEIPS)"},
	{"A000000025010402", "American Express (ExpressPay)"},
	{"A0000000031010", "Visa"},
	{"A0000000032010", "Visa Electron"},
	{"A0000000032020", "V PAY"},
	{"A0000000041010", "Mastercard"},
	{"A0000000043060", "Maestro"},
	{"A0000000651010", "JCB"},
	{"A0000001523010", "Discover / Diners"},
	{"A000000333010101", "UnionPay"},
}

// ErrNoApplications is returned when no EMV payment applications are found.
var ErrNoApplications = errors.New("emv: no EMV applications found")

// AppEntry is a discovered payment application from PSE/PPSE or AID probing.
type AppEntry struct {
	AID           string `json:"aid"`
	Label         string `json:"label,omitempty"`
	PreferredName string `json:"preferred_name,omitempty"`
	Priority      int    `json:"priority,omitempty"`
}

// CVMRule is a decoded entry from the Cardholder Verification Method list (tag 8E).
type CVMRule struct {
	Method       string `json:"method"`
	Condition    string `json:"condition"`
	FailIfUnsupp bool   `json:"fail_if_unsupported"`
}

// LogRecord is a single parsed transaction log entry (tag 9F4D / 9F4F).
type LogRecord struct {
	Amount   string            `json:"amount,omitempty"`
	Currency string            `json:"currency,omitempty"`
	Date     string            `json:"date,omitempty"`
	Country  string            `json:"country,omitempty"`
	Type     string            `json:"type,omitempty"`
	ATC      string            `json:"atc,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

// ApplicationInfo holds the parsed metadata and records of one EMV application.
type ApplicationInfo struct {
	AID            string      `json:"aid"`
	Scheme         string      `json:"scheme,omitempty"`
	Label          string      `json:"label,omitempty"`
	PreferredName  string      `json:"preferred_name,omitempty"`
	Language       string      `json:"language,omitempty"`
	PAN            string      `json:"pan,omitempty"`
	PANSequence    string      `json:"pan_sequence,omitempty"`
	CardholderName string      `json:"cardholder_name,omitempty"`
	EffectiveDate  string      `json:"effective_date,omitempty"`
	ExpiryDate     string      `json:"expiry_date,omitempty"`
	IssuerCountry  string      `json:"issuer_country,omitempty"`
	CurrencyCode   string      `json:"currency_code,omitempty"`
	ServiceCode    string      `json:"service_code,omitempty"`
	PINTryCounter  *int        `json:"pin_try_counter,omitempty"`
	ATC            *int        `json:"atc,omitempty"`
	LastOnlineATC  *int        `json:"last_online_atc,omitempty"`
	CVMList        []CVMRule   `json:"cvm_list,omitempty"`
	HasIssuerCert  bool        `json:"has_issuer_cert"`
	HasICCCert     bool        `json:"has_icc_cert"`
	RecordsRead    int         `json:"records_read"`
	UsedGPO        bool        `json:"used_gpo"`
	TransactionLog []LogRecord `json:"transaction_log,omitempty"`
	PDOL           string      `json:"pdol,omitempty"`
}

// InspectOptions configures Card.Inspect.
type InspectOptions struct {
	// Contactless probes PPSE (2PAY.SYS.DDF01) before PSE (1PAY.SYS.DDF01).
	Contactless bool
	// AllowGPO sends GET PROCESSING OPTIONS to retrieve the exact AFL.
	// Note: some cards increment their ATC on GPO.
	AllowGPO bool
	// AID restricts inspection to a single hex-encoded AID if non-empty.
	AID string
}

// Card wraps an iso7816.Transmitter for read-only EMV inspection.
type Card struct {
	ch *iso7816.Channel
}

// Open wraps tx as an EMV Card.
func Open(tx iso7816.Transmitter) *Card {
	return &Card{ch: iso7816.NewChannel(tx)}
}

// Do transmits a command and parses its response payload using a Go 1.27 generic method.
func (c *Card) Do[T any](ctx context.Context, cmd iso7816.Command, parse func([]byte) (T, error)) (T, error) {
	return c.ch.Do[T](ctx, cmd, parse)
}

// GetData issues GET DATA (INS 0xCA) for a 1- or 2-byte tag and parses its value.
func (c *Card) GetData[T any](ctx context.Context, tag uint16, parse func([]byte) (T, error)) (T, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{
		CLA: 0x80,
		INS: 0xCA,
		P1:  byte(tag >> 8),
		P2:  byte(tag),
		Ne:  256,
	})
	var zero T
	if err != nil {
		return zero, err
	}
	if resp.Status != iso7816.StatusOK {
		return zero, fmt.Errorf("emv: GET DATA %04X status %04X", tag, uint16(resp.Status))
	}
	if val, ok := tlv.Find(resp.Data, tlv.Tag(tag)); ok {
		return parse(val)
	}
	return parse(resp.Data)
}

func (c *Card) selectDF(ctx context.Context, name []byte) ([]byte, bool, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{
		CLA:  0x00,
		INS:  0xA4,
		P1:   0x04,
		P2:   0x00,
		Data: name,
		Ne:   256,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Status != iso7816.StatusOK {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

func (c *Card) readRecord(ctx context.Context, sfi, rec byte) ([]byte, bool, error) {
	resp, err := c.ch.Send(ctx, iso7816.Command{
		CLA: 0x00,
		INS: 0xB2,
		P1:  rec,
		P2:  (sfi << 3) | 0x04,
		Ne:  256,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Status != iso7816.StatusOK {
		return nil, false, nil
	}
	return resp.Data, true, nil
}

// Discover lists EMV payment applications via PSE/PPSE, falling back to WellKnownAIDs.
func (c *Card) Discover(ctx context.Context, contactless bool) ([]AppEntry, error) {
	seen := make(map[string]bool)
	var apps []AppEntry
	add := func(e AppEntry) {
		e.AID = strings.ToUpper(e.AID)
		if e.AID == "" || seen[e.AID] {
			return
		}
		seen[e.AID] = true
		apps = append(apps, e)
	}

	if contactless {
		if fci, ok, err := c.selectDF(ctx, AIDPPSE); err == nil && ok {
			for _, e := range parseAppTemplates(fci) {
				add(e)
			}
		}
	} else {
		if fci, ok, err := c.selectDF(ctx, AIDPSE); err == nil && ok {
			if sfiBytes, ok := findDeep(fci, 0x88); ok && len(sfiBytes) == 1 {
				for rec := byte(1); rec <= 10; rec++ {
					data, ok, err := c.readRecord(ctx, sfiBytes[0], rec)
					if err != nil || !ok {
						break
					}
					for _, e := range parseAppTemplates(data) {
						add(e)
					}
				}
			}
		}
	}

	if len(apps) > 0 {
		return apps, nil
	}

	// Fallback: probe well-known AIDs directly.
	for _, k := range WellKnownAIDs {
		raw, _ := hex.DecodeString(k.AID)
		fci, ok, err := c.selectDF(ctx, raw)
		if err != nil || !ok {
			continue
		}
		entry := AppEntry{AID: k.AID}
		if v, ok := findDeep(fci, 0x50); ok {
			entry.Label = strings.TrimSpace(string(v))
		}
		if v, ok := findDeep(fci, 0x9F12); ok {
			entry.PreferredName = strings.TrimSpace(string(v))
		}
		add(entry)
	}
	if len(apps) == 0 {
		return nil, ErrNoApplications
	}
	return apps, nil
}

// Inspect discovers and reads all matching EMV applications on the card.
func (c *Card) Inspect(ctx context.Context, opts InspectOptions) ([]ApplicationInfo, error) {
	var entries []AppEntry
	if opts.AID != "" {
		entries = []AppEntry{{AID: strings.ToUpper(strings.ReplaceAll(opts.AID, " ", ""))}}
	} else {
		var err error
		entries, err = c.Discover(ctx, opts.Contactless)
		if err != nil {
			return nil, err
		}
	}

	var out []ApplicationInfo
	for _, e := range entries {
		aidBytes, err := hex.DecodeString(e.AID)
		if err != nil {
			return nil, fmt.Errorf("emv: invalid AID %q: %w", e.AID, err)
		}
		fci, ok, err := c.selectDF(ctx, aidBytes)
		if err != nil || !ok {
			continue
		}
		info := ApplicationInfo{
			AID:           e.AID,
			Scheme:        schemeName(e.AID),
			Label:         e.Label,
			PreferredName: e.PreferredName,
		}
		applyTLV(&info, fci)

		// Read-only counters via GET DATA.
		if n, err := c.GetData[int](ctx, 0x9F17, parseBigEndianInt); err == nil {
			info.PINTryCounter = &n
		}
		if n, err := c.GetData[int](ctx, 0x9F36, parseBigEndianInt); err == nil {
			info.ATC = &n
		}
		if n, err := c.GetData[int](ctx, 0x9F13, parseBigEndianInt); err == nil {
			info.LastOnlineATC = &n
		}

		// Optional GPO to fetch AFL.
		var afl []byte
		if opts.AllowGPO {
			pdol, _ := findDeep(fci, 0x9F38)
			if len(pdol) > 0 {
				info.PDOL = strings.ToUpper(hex.EncodeToString(pdol))
			}
			if gotAFL, ok := c.gpo(ctx, pdol); ok {
				info.UsedGPO = true
				afl = gotAFL
			}
		}

		if len(afl) >= 4 && len(afl)%4 == 0 {
			for i := 0; i < len(afl); i += 4 {
				sfi := afl[i] >> 3
				first := afl[i+1]
				last := afl[i+2]
				for rec := first; rec <= last; rec++ {
					data, ok, err := c.readRecord(ctx, sfi, rec)
					if err != nil || !ok {
						break
					}
					info.RecordsRead++
					applyTLV(&info, data)
				}
			}
		} else {
			// Safe read-only probe of common SFIs without bumping ATC via GPO.
			for sfi := byte(1); sfi <= 3; sfi++ {
				for rec := byte(1); rec <= 6; rec++ {
					data, ok, err := c.readRecord(ctx, sfi, rec)
					if err != nil || !ok {
						break
					}
					info.RecordsRead++
					applyTLV(&info, data)
				}
			}
		}

		// Optional transaction log (9F4D = SFI||count, 9F4F = format DOL).
		if logEntry, ok := findDeep(fci, 0x9F4D); ok && len(logEntry) == 2 {
			logSFI, logCount := logEntry[0], logEntry[1]
			logFmt, _ := c.GetData[[]byte](ctx, 0x9F4F, func(b []byte) ([]byte, error) { return bytes.Clone(b), nil })
			for rec := byte(1); rec <= logCount; rec++ {
				data, ok, err := c.readRecord(ctx, logSFI, rec)
				if err != nil || !ok || isAllZero(data) {
					break
				}
				info.TransactionLog = append(info.TransactionLog, parseLogRecord(data, logFmt))
			}
		}

		out = append(out, info)
	}
	if len(out) == 0 {
		return nil, ErrNoApplications
	}
	return out, nil
}

func (c *Card) gpo(ctx context.Context, pdol []byte) ([]byte, bool) {
	pdolData := buildPDOL(pdol)
	body := tlv.Append(nil, 0x83, pdolData)
	resp, err := c.ch.Send(ctx, iso7816.Command{
		CLA:  0x80,
		INS:  0xA8,
		P1:   0x00,
		P2:   0x00,
		Data: body,
		Ne:   256,
	})
	if err != nil || resp.Status != iso7816.StatusOK {
		return nil, false
	}
	// Format 1: 80 [ AIP(2) || AFL... ]
	if v, ok := tlv.Find(resp.Data, 0x80); ok && len(v) > 2 {
		return v[2:], true
	}
	// Format 2: 77 [ 82 AIP, 94 AFL ]
	if v, ok := findDeep(resp.Data, 0x94); ok {
		return v, true
	}
	return nil, true
}

func buildPDOL(pdol []byte) []byte {
	if len(pdol) == 0 {
		return nil
	}
	now := time.Now().UTC()
	dateBCD, _ := hex.DecodeString(now.Format("060102"))
	var out []byte
	for _, entry := range parseDOL(pdol) {
		val := make([]byte, entry.len)
		switch entry.tag {
		case 0x9F66: // TTQ
			copy(val, []byte{0x36, 0x00, 0x00, 0x00})
		case 0x9F1A, 0x5F2A: // Country / Currency: Sweden / SEK (0752)
			copy(val, []byte{0x07, 0x52})
		case 0x9A: // Transaction date YYMMDD
			copy(val, dateBCD)
		case 0x9F37: // Unpredictable number
			copy(val, []byte{0x12, 0x34, 0x56, 0x78})
		}
		out = append(out, val...)
	}
	return out
}

type dolEntry struct {
	tag tlv.Tag
	len int
}

func parseDOL(b []byte) []dolEntry {
	var out []dolEntry
	for i := 0; i < len(b); {
		tag := uint32(b[i])
		i++
		if tag&0x1F == 0x1F {
			for i < len(b) {
				tag = (tag << 8) | uint32(b[i])
				cont := b[i]&0x80 != 0
				i++
				if !cont {
					break
				}
			}
		}
		if i >= len(b) {
			break
		}
		l := int(b[i])
		i++
		out = append(out, dolEntry{tag: tlv.Tag(tag), len: l})
	}
	return out
}

func parseLogRecord(data, formatDOL []byte) LogRecord {
	lr := LogRecord{Fields: make(map[string]string)}
	if len(formatDOL) == 0 {
		lr.Fields["raw"] = strings.ToUpper(hex.EncodeToString(data))
		return lr
	}
	off := 0
	for _, e := range parseDOL(formatDOL) {
		if off+e.len > len(data) {
			break
		}
		v := data[off : off+e.len]
		off += e.len
		hx := strings.ToUpper(hex.EncodeToString(v))
		switch e.tag {
		case 0x9F02:
			lr.Amount = formatAmountBCD(v)
		case 0x5F2A:
			lr.Currency = lookupCurrency(hx)
		case 0x9A:
			lr.Date = formatDateYYMMDD(hx)
		case 0x9F1A:
			lr.Country = lookupCountry(hx)
		case 0x9C:
			lr.Type = hx
		case 0x9F36:
			lr.ATC = hx
		default:
			lr.Fields[fmt.Sprintf("%X", uint32(e.tag))] = hx
		}
	}
	return lr
}

func applyTLV(info *ApplicationInfo, data []byte) {
	walkTLV(data, func(tag tlv.Tag, val []byte) {
		switch tag {
		case 0x50:
			if info.Label == "" {
				info.Label = strings.TrimSpace(string(val))
			}
		case 0x9F12:
			if info.PreferredName == "" {
				info.PreferredName = strings.TrimSpace(string(val))
			}
		case 0x5F2D:
			info.Language = strings.TrimSpace(string(val))
		case 0x5A:
			info.PAN = strings.TrimRight(strings.ToUpper(hex.EncodeToString(val)), "F")
		case 0x5F34:
			info.PANSequence = strings.ToUpper(hex.EncodeToString(val))
		case 0x5F20:
			name := strings.TrimSpace(string(val))
			if name != "" && name != "/" {
				info.CardholderName = name
			}
		case 0x5F24:
			info.ExpiryDate = formatDateYYMMDD(strings.ToUpper(hex.EncodeToString(val)))
		case 0x5F25:
			info.EffectiveDate = formatDateYYMMDD(strings.ToUpper(hex.EncodeToString(val)))
		case 0x5F28:
			info.IssuerCountry = lookupCountry(strings.ToUpper(hex.EncodeToString(val)))
		case 0x9F42, 0x5F2A:
			if info.CurrencyCode == "" {
				info.CurrencyCode = lookupCurrency(strings.ToUpper(hex.EncodeToString(val)))
			}
		case 0x5F30:
			info.ServiceCode = strings.TrimLeft(strings.ToUpper(hex.EncodeToString(val)), "0")
		case 0x57: // Track 2 Equivalent Data: PAN 'D' YYMM ServiceCode ...
			t2 := strings.ToUpper(hex.EncodeToString(val))
			if pan, rest, ok := strings.Cut(t2, "D"); ok {
				if info.PAN == "" {
					info.PAN = pan
				}
				if info.ExpiryDate == "" && len(rest) >= 4 {
					info.ExpiryDate = "20" + rest[0:2] + "-" + rest[2:4]
				}
				if info.ServiceCode == "" && len(rest) >= 7 {
					info.ServiceCode = rest[4:7]
				}
			}
		case 0x8E:
			info.CVMList = parseCVMList(val)
		case 0x90:
			info.HasIssuerCert = true
		case 0x9F46:
			info.HasICCCert = true
		}
	})
}

func parseAppTemplates(data []byte) []AppEntry {
	var apps []AppEntry
	walkTLV(data, func(tag tlv.Tag, val []byte) {
		if tag != 0x61 {
			return
		}
		var e AppEntry
		if v, ok := findDeep(val, 0x4F); ok {
			e.AID = strings.ToUpper(hex.EncodeToString(v))
		}
		if v, ok := findDeep(val, 0x50); ok {
			e.Label = strings.TrimSpace(string(v))
		}
		if v, ok := findDeep(val, 0x9F12); ok {
			e.PreferredName = strings.TrimSpace(string(v))
		}
		if v, ok := findDeep(val, 0x87); ok && len(v) == 1 {
			e.Priority = int(v[0] & 0x0F)
		}
		if e.AID != "" {
			apps = append(apps, e)
		}
	})
	return apps
}

func walkTLV(data []byte, fn func(tlv.Tag, []byte)) {
	for item, err := range tlv.All(data) {
		if err != nil {
			return
		}
		fn(item.Tag, item.Value)
		if isConstructed(item.Tag) {
			walkTLV(item.Value, fn)
		}
	}
}

func findDeep(data []byte, want tlv.Tag) ([]byte, bool) {
	var found []byte
	ok := false
	walkTLV(data, func(tag tlv.Tag, val []byte) {
		if !ok && tag == want {
			found = val
			ok = true
		}
	})
	return found, ok
}

func isConstructed(tag tlv.Tag) bool {
	v := uint32(tag)
	for v > 0xFF {
		v >>= 8
	}
	return v&0x20 != 0
}

func parseCVMList(b []byte) []CVMRule {
	if len(b) < 10 {
		return nil
	}
	// First 8 bytes are Amount X and Amount Y.
	var rules []CVMRule
	for i := 8; i+1 < len(b); i += 2 {
		c1, c2 := b[i], b[i+1]
		rules = append(rules, CVMRule{
			Method:       cvmMethod(c1 & 0x3F),
			Condition:    cvmCondition(c2),
			FailIfUnsupp: c1&0x40 == 0,
		})
	}
	return rules
}

func cvmMethod(m byte) string {
	switch m {
	case 0x00:
		return "Fail CVM"
	case 0x01:
		return "Plaintext PIN (ICC)"
	case 0x02:
		return "Enciphered PIN (online)"
	case 0x03:
		return "Plaintext PIN (ICC) + signature"
	case 0x04:
		return "Enciphered PIN (ICC)"
	case 0x05:
		return "Enciphered PIN (ICC) + signature"
	case 0x1E:
		return "Signature (paper)"
	case 0x1F:
		return "No CVM required"
	default:
		return fmt.Sprintf("Method 0x%02X", m)
	}
}

func cvmCondition(c byte) string {
	switch c {
	case 0x00:
		return "Always"
	case 0x01:
		return "Unattended cash"
	case 0x02:
		return "Not cash/cashback"
	case 0x03:
		return "If terminal supports CVM"
	case 0x04:
		return "Manual cash"
	case 0x05:
		return "Purchase with cashback"
	case 0x06:
		return "Under X"
	case 0x07:
		return "Over X"
	case 0x08:
		return "Under Y"
	case 0x09:
		return "Over Y"
	default:
		return fmt.Sprintf("Cond 0x%02X", c)
	}
}

// MaskPAN masks all digits except the first 4 and last 4 (e.g. 3712•••••••0001).
func MaskPAN(pan string) string {
	if len(pan) <= 8 {
		return pan
	}
	return pan[:4] + strings.Repeat("•", len(pan)-8) + pan[len(pan)-4:]
}

func schemeName(aid string) string {
	switch {
	case strings.HasPrefix(aid, "A000000025"):
		return "American Express"
	case strings.HasPrefix(aid, "A000000003"):
		return "Visa"
	case strings.HasPrefix(aid, "A000000004"):
		return "Mastercard"
	case strings.HasPrefix(aid, "A000000065"):
		return "JCB"
	case strings.HasPrefix(aid, "A000000152"):
		return "Discover"
	case strings.HasPrefix(aid, "A000000333"):
		return "UnionPay"
	default:
		return ""
	}
}

func parseBigEndianInt(b []byte) (int, error) {
	if len(b) == 0 || len(b) > 4 {
		return 0, errors.New("emv: invalid integer length")
	}
	var buf [4]byte
	copy(buf[4-len(b):], b)
	return int(binary.BigEndian.Uint32(buf[:])), nil
}

func formatDateYYMMDD(hx string) string {
	if len(hx) == 6 {
		return "20" + hx[0:2] + "-" + hx[2:4] + "-" + hx[4:6]
	}
	if len(hx) == 4 {
		return "20" + hx[0:2] + "-" + hx[2:4]
	}
	return hx
}

func formatAmountBCD(b []byte) string {
	s := strings.TrimLeft(hex.EncodeToString(b), "0")
	if s == "" {
		return "0.00"
	}
	for len(s) < 3 {
		s = "0" + s
	}
	return s[:len(s)-2] + "." + s[len(s)-2:]
}

func lookupCurrency(code string) string {
	code = strings.TrimLeft(code, "0")
	switch code {
	case "752":
		return "SEK"
	case "978":
		return "EUR"
	case "840":
		return "USD"
	case "826":
		return "GBP"
	case "578":
		return "NOK"
	case "208":
		return "DKK"
	default:
		return code
	}
}

func lookupCountry(code string) string {
	code = strings.TrimLeft(code, "0")
	switch code {
	case "752":
		return "SE"
	case "840":
		return "US"
	case "826":
		return "GB"
	case "276":
		return "DE"
	case "578":
		return "NO"
	case "208":
		return "DK"
	case "246":
		return "FI"
	default:
		return code
	}
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
