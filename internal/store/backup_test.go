// SPDX-License-Identifier: MPL-2.0

package store

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTablesAreAllKnown(t *testing.T) {
	s, _ := openFile(t)
	have, err := query(t.Context(), s.db, func(scan func(...any) error) (n string, err error) { err = scan(&n); return n, err },
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name <> 'schema_version' ORDER BY name")
	must(t, err)
	want := slices.Sorted(slices.Values(tables))
	if !slices.Equal(have, want) {
		t.Errorf("the list for backups isn't complete:\n%v\n%v", have, want)
	}
}

func full(t *testing.T) *Store {
	s, tn := withAdmin(t)
	ctx := t.Context()
	until := time.Now().Add(time.Hour).Truncate(time.Microsecond).UTC()
	h, err := s.LocalHost(ctx, tn, Host{ID: "h", Name: "vpn"})
	must(t, err)
	must(t, s.CreateInterface(ctx, tn, Interface{ID: "i", HostID: h.ID, Name: "wg0", PublicKey: "K", ListenPort: 51820, Addresses: []string{"10.0.0.1/24"}}, nil, []Network{{"n", "h", "Office", "10.1.0.0/16"}}, change))
	must(t, s.CreatePeer(ctx, tn, Peer{ID: "p", InterfaceID: "i", Kind: "guest", Name: "Ádám telefonja ✓", OwnerID: "u1", PublicKey: "P", KeyOrigin: "server", State: "active", AccessMode: "selected", NetworkIDs: []string{"n"},
		Addresses: []string{"10.0.0.7", "fd00::7"}, ExpiresAt: &until, SecretPlace: "database"}, "encrypted", change))
	must(t, s.AddFactor(ctx, tn, Factor{ID: "f", UserID: "u1", Type: "totp", Name: "App", Secret: "S"}))
	must(t, s.CreateLink(ctx, tn, Link{ID: "l", PeerID: "p", State: "open", CreatedBy: "A", TokenHash: "th", CodeHash: "ch", AttemptsLeft: 5, CreatedAt: time.Now(), ExpiresAt: until}, change))
	must(t, s.CreateToken(ctx, tn, Token{ID: "k", Name: "Ansible", Scopes: []string{"peers:read"}, CreatedBy: "A", CreatedAt: time.Now(), ExpiresAt: until}, "value", change))
	must(t, s.CreateSession(ctx, "token", Session{TenantID: tn, UserID: "u1", Level: LevelFull, LoginAt: time.Now(), LastSeenAt: time.Now(), ExpireAt: until}))
	return s
}

func TestBackup(t *testing.T) {
	from := full(t)
	ctx := t.Context()
	b, err := from.Backup(ctx)
	must(t, err)
	var file bytes.Buffer
	must(t, b.Write(&file))
	raw := bytes.Clone(file.Bytes())
	got, err := ReadBackup(&file)
	must(t, err)
	if got.Tenant != b.Tenant || got.Size() != b.Size() || !got.At().Equal(b.At()) || got.Size() < 10 {
		t.Errorf("%+v %d %v", got.Tenant, got.Size(), got.At())
	}
	// Into a new file, and with PostgreSQL also into another database there.
	other, _ := openFile(t)
	same, _ := open(t)
	for _, to := range []*Store{other, same, from} {
		if to != from {
			if yes, err := to.Empty(ctx); !yes || err != nil {
				t.Error("not empty", err)
			}
		}
		want, err := from.Peers(ctx, "t1", PeerFilter{})
		must(t, err)
		must(t, to.Restore(ctx, got, change))
		have, err := to.Peers(ctx, "t1", PeerFilter{})
		must(t, err)
		if !reflect.DeepEqual(want, have) || len(have) != 1 {
			t.Errorf("devices differ:\n%+v\n%+v", want, have)
		}
		if v, err := to.Secret(ctx, "t1", "p"); v != "encrypted" || err != nil {
			t.Error(v, err)
		}
		if _, err := to.Session(ctx, "token"); !errors.Is(err, ErrNotFound) {
			t.Error("an old session is valid again")
		}
		// What was withdrawn after the backup must not work again.
		if l, err := to.Links(ctx, "t1", "p"); err != nil || len(l) != 1 || l[0].State != "withdrawn" {
			t.Error("an old link is open again", l, err)
		}
		if l, err := to.Tokens(ctx, "t1"); err != nil || len(l) != 0 {
			t.Error("an old API token is valid again", l, err)
		}
		if yes, err := to.Empty(ctx); yes || err != nil {
			t.Error("still empty", err)
		}
		// The rules of the database are back too.
		for _, q := range []string{"UPDATE change_log SET action = 'x'", "DELETE FROM change_log"} {
			if _, err := to.db.ExecContext(ctx, q); err == nil {
				t.Errorf("%s: %s worked", to.Kind(), q)
			}
		}
	}

	// Broken files change nothing.
	pack := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		io.WriteString(z, s)
		z.Close()
		return b.Bytes()
	}
	const head = `{"format":"hidvedo-backup","version":1,"schema":1}` + "\n"
	for name, f := range map[string][]byte{
		"empty": nil, "text": []byte("hello"), "other": pack(`{"format":"x"}`), "cut": raw[:len(raw)-20], "damaged": append(bytes.Clone(raw[:len(raw)-6]), 1, 2, 3, 4, 5, 6),
		"newer": pack(`{"format":"hidvedo-backup","version":1,"schema":999}`), "no end": pack(head), "missing": pack(head + `{"end":true,"rows":5}`),
		"table": pack(head + `{"table":"sqlite_master","row":{"a":"b"}}`), "session": pack(head + `{"table":"session","row":{"a":"b"}}`),
		"field": pack(head + `{"table":"users","row":{"id) --":"b"}}`), "type": pack(head + `{"table":"users","row":{"id":[1]}}`), "number": pack(head + `{"table":"users","row":{"id":1.5}}`),
		"no tenant": pack(head + `{"end":true}`),
	} {
		if _, err := ReadBackup(bytes.NewReader(f)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := *got
	bad.rows = append(slices.Clone(got.rows), backupLine{Table: "users", Row: map[string]any{"id": "x"}})
	if err := from.Restore(ctx, &bad, change); err == nil {
		t.Error("a broken record was accepted")
	}
	if p, err := from.Peers(ctx, "t1", PeerFilter{}); len(p) != 1 || err != nil {
		t.Error("a failed restore changed something", err)
	}
	empty, _ := openFile(t)
	if _, err := empty.Backup(ctx); err == nil || !strings.Contains(err.Error(), "no data") {
		t.Error(err)
	}
}

// A backup of an older version gets the tables of that version first.
func TestOldBackup(t *testing.T) {
	s, _ := open(t)
	b := &Backup{head: backupHead{Schema: 1}, Tenant: Tenant{ID: "t1"}, rows: []backupLine{
		{Table: "tenant", Row: map[string]any{"id": "t1", "name": "T", "wrapped_key": "K", "created_at": int64(1)}},
		{Table: "change_log", Row: map[string]any{"tenant_id": "t1", "id": "c", "at": int64(1), "actor_type": "user", "actor_name": "A", "action": "old"}}}}
	must(t, s.Restore(t.Context(), b, change))
	l, err := s.Changes(t.Context(), "t1", "", "", 10)
	if err != nil || len(l) != 2 {
		t.Error(l, err)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM peer"); n != 0 {
		t.Error(n)
	}
}
