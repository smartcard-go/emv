package emv_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/smartcard-go/emv"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

type fakeAmex struct {
	selected string
	sawBad   bool
	gpoCount int
}

func (f *fakeAmex) Transmit(_ context.Context, raw []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return []byte{0x6F, 0x00}, nil
	}
	if cmd.INS == 0x20 || cmd.INS == 0xAE { // VERIFY or GENERATE AC
		f.sawBad = true
		return []byte{0x69, 0x85}, nil
	}
	switch cmd.INS {
	case 0xA4: // SELECT
		if bytes.Equal(cmd.Data, emv.AIDPSE) {
			f.selected = "PSE"
			return append(tlv.Append(nil, 0x6F, tlv.Append(nil, 0xA5, tlv.Append(nil, 0x88, []byte{0x01}))), 0x90, 0x00), nil
		}
		aidHex := hex.EncodeToString(cmd.Data)
		if aidHex == "a00000002501" {
			f.selected = "AMEX"
			fci := tlv.AppendConstructed(nil, 0x6F, func(b []byte) []byte {
				return tlv.AppendConstructed(b, 0xA5, func(b []byte) []byte {
					b = tlv.Append(b, 0x50, []byte("AMERICAN EXPRESS"))
					b = tlv.Append(b, 0x5F2D, []byte("en"))
					return tlv.AppendConstructed(b, 0xBF0C, func(b []byte) []byte {
						return tlv.Append(b, 0x9F4D, []byte{0x0B, 0x01})
					})
				})
			})
			return append(fci, 0x90, 0x00), nil
		}
		return []byte{0x6A, 0x82}, nil

	case 0xA8: // GPO
		f.gpoCount++
		// AIP(2) + AFL: SFI 1, rec 1..1, offline 0
		return append(tlv.Append(nil, 0x80, []byte{0x1C, 0x00, 0x08, 0x01, 0x01, 0x00}), 0x90, 0x00), nil

	case 0xCA: // GET DATA
		tag := uint16(cmd.P1)<<8 | uint16(cmd.P2)
		switch tag {
		case 0x9F17:
			return append(tlv.Append(nil, 0x9F17, []byte{0x03}), 0x90, 0x00), nil
		case 0x9F36:
			return append(tlv.Append(nil, 0x9F36, []byte{0x00, 0x2A}), 0x90, 0x00), nil
		case 0x9F4F:
			// Amount(6), Currency(2), Date(3), Country(2)
			return append(tlv.Append(nil, 0x9F4F, []byte{0x9F, 0x02, 0x06, 0x5F, 0x2A, 0x02, 0x9A, 0x03, 0x9F, 0x1A, 0x02}), 0x90, 0x00), nil
		}
		return []byte{0x6A, 0x88}, nil

	case 0xB2: // READ RECORD
		sfi := cmd.P2 >> 3
		rec := cmd.P1
		if f.selected == "PSE" && sfi == 1 && rec == 1 {
			aid, _ := hex.DecodeString("A00000002501")
			r := tlv.AppendConstructed(nil, 0x70, func(b []byte) []byte {
				return tlv.AppendConstructed(b, 0x61, func(b []byte) []byte {
					b = tlv.Append(b, 0x4F, aid)
					return tlv.Append(b, 0x50, []byte("AMERICAN EXPRESS"))
				})
			})
			return append(r, 0x90, 0x00), nil
		}
		if f.selected == "AMEX" && sfi == 1 && rec == 1 {
			pan, _ := hex.DecodeString("371234567890001F")
			r := tlv.AppendConstructed(nil, 0x70, func(b []byte) []byte {
				b = tlv.Append(b, 0x5A, pan)
				b = tlv.Append(b, 0x5F20, []byte("LILLTHORS/CHRISTOPHER"))
				b = tlv.Append(b, 0x5F24, []byte{0x29, 0x12, 0x31})
				b = tlv.Append(b, 0x5F28, []byte{0x07, 0x52})
				b = tlv.Append(b, 0x9F42, []byte{0x07, 0x52})
				// CVM: X=0, Y=0, Enciphered PIN online (always), No CVM (if supported)
				b = tlv.Append(b, 0x8E, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x42, 0x00, 0x1F, 0x03})
				return tlv.Append(b, 0x90, []byte{0x01, 0x02})
			})
			return append(r, 0x90, 0x00), nil
		}
		if f.selected == "AMEX" && sfi == 0x0B && rec == 1 {
			entry, _ := hex.DecodeString("00000001255007522612150752")
			return append(entry, 0x90, 0x00), nil
		}
		return []byte{0x6A, 0x83}, nil
	}
	return []byte{0x6D, 0x00}, nil
}

func TestInspect_Amex(t *testing.T) {
	ctx := context.Background()
	sim := &fakeAmex{}
	card := emv.Open(sim)

	apps, err := card.Inspect(ctx, emv.InspectOptions{AllowGPO: false})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if sim.sawBad {
		t.Fatal("sent forbidden VERIFY or GENERATE AC command")
	}
	if sim.gpoCount != 0 {
		t.Fatalf("GPO sent when AllowGPO=false")
	}
	if len(apps) != 1 {
		t.Fatalf("got %d apps, want 1", len(apps))
	}
	a := apps[0]
	if a.Scheme != "American Express" || a.PAN != "371234567890001" {
		t.Fatalf("unexpected app: %+v", a)
	}
	if got := emv.MaskPAN(a.PAN); got != "3712•••••••0001" {
		t.Fatalf("MaskPAN = %q", got)
	}
	if a.CardholderName != "LILLTHORS/CHRISTOPHER" || a.ExpiryDate != "2029-12-31" {
		t.Fatalf("unexpected holder/expiry: %+v", a)
	}
	if a.IssuerCountry != "SE" || a.CurrencyCode != "SEK" {
		t.Fatalf("unexpected locale: %+v", a)
	}
	if a.PINTryCounter == nil || *a.PINTryCounter != 3 || a.ATC == nil || *a.ATC != 42 {
		t.Fatalf("unexpected counters: pin=%v atc=%v", a.PINTryCounter, a.ATC)
	}
	if len(a.CVMList) != 2 || len(a.TransactionLog) != 1 || a.TransactionLog[0].Amount != "125.50" {
		t.Fatalf("unexpected cvm/log: %+v %+v", a.CVMList, a.TransactionLog)
	}

	// With GPO enabled.
	apps, err = card.Inspect(ctx, emv.InspectOptions{AllowGPO: true})
	if err != nil || sim.gpoCount != 1 || !apps[0].UsedGPO {
		t.Fatalf("AllowGPO failed: err=%v gpo=%d", err, sim.gpoCount)
	}
}
