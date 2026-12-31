// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"hidvedo/internal/masterkey"
	"hidvedo/internal/store"
)

func (c config) databaseFile() string { return filepath.Join(c.dataDir, "hidvedo.db") }

// restoreFile is a checked backup that waits for the next start.
func (c config) restoreFile() string { return filepath.Join(c.dataDir, "restore") }

func openStore(ctx context.Context, c config) (*store.Store, error) {
	if c.postgres.URL == "" {
		return store.Open(ctx, c.databaseFile())
	}
	st, err := store.OpenPostgres(ctx, c.postgres)
	if err != nil {
		return nil, fmt.Errorf("PostgreSQL: %w", err)
	}
	return st, nil
}

// prepareStore opens the database for the server. The first start with
// PostgreSQL takes the data out of the SQLite file; a waiting backup is restored.
func prepareStore(ctx context.Context, c config) (*store.Store, error) {
	st, err := openStore(ctx, c)
	if err != nil {
		return nil, err
	}
	if c.postgres.URL != "" {
		if err := moveFromFile(ctx, c, st); err != nil {
			st.Close()
			return nil, fmt.Errorf("moving the data from SQLite to PostgreSQL failed, nothing was changed: %w", err)
		}
	}
	if err := restoreWaiting(ctx, c, st); err != nil {
		// The old data is still complete, so the server can go on with it.
		slog.Error("the backup wasn't restored, nothing was changed", "error", err)
	}
	return st, nil
}

func moveFromFile(ctx context.Context, c config, to *store.Store) error {
	if _, err := os.Stat(c.databaseFile()); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if empty, err := to.Empty(ctx); err != nil || !empty {
		return err
	}
	from, err := store.Open(ctx, c.databaseFile())
	if err != nil {
		return err
	}
	defer from.Close()
	if empty, err := from.Empty(ctx); err != nil || empty {
		return err
	}
	b, err := from.Backup(ctx)
	if err != nil {
		return err
	}
	if err := to.Restore(ctx, b, store.Change{ActorType: "system", ActorName: "server", Action: "database.moved", Detail: map[string]any{"to": to.Kind()}}); err != nil {
		return err
	}
	if err := from.Close(); err != nil {
		return err
	}
	old := c.databaseFile() + ".moved"
	slog.Info("the data is now in PostgreSQL. The old file isn't used any more; delete it when you are sure", "records", b.Size(), "file", old)
	return os.Rename(c.databaseFile(), old)
}

func restoreWaiting(ctx context.Context, c config, st *store.Store) error {
	raw, err := os.ReadFile(c.restoreFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Only one attempt, also if it fails.
	defer os.Remove(c.restoreFile())
	b, err := checkBackup(ctx, c, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	empty, err := st.Empty(ctx)
	if err != nil {
		return err
	}
	if !empty {
		now, err := st.Backup(ctx)
		if err != nil {
			return err
		}
		name := filepath.Join(c.dataDir, "before-restore-"+time.Now().UTC().Format("20060102T150405")+".backup")
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := errors.Join(now.Write(f), f.Sync(), f.Close()); err != nil {
			return err
		}
		slog.Info("the state before is kept", "file", name)
	}
	if err := st.Restore(ctx, b, store.Change{ActorType: "system", ActorName: "server", Action: "backup.restored", Detail: map[string]any{"made": b.At().Format(time.RFC3339)}}); err != nil {
		return err
	}
	slog.Info("the backup was restored", "made", b.At(), "records", b.Size())
	return nil
}

// checkBackup also makes sure that our master key opens the secrets in it.
func checkBackup(ctx context.Context, c config, r io.Reader) (*store.Backup, error) {
	b, err := store.ReadBackup(r)
	if err != nil {
		return nil, err
	}
	if _, err := masterkey.Open(ctx, c.keyDir, b.Tenant.ID, b.Tenant.WrappedKey); err != nil {
		return nil, fmt.Errorf("the master key here can't open this backup: %w", err)
	}
	return b, nil
}

// backup writes everything to out, also while the server runs.
func backup(ctx context.Context, c config, out io.Writer) error {
	if f, ok := out.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 && st.Mode()&os.ModeDevice != 0 && f.Name() != os.DevNull {
			return errors.New("please write the backup to a file: hidvedo backup > file")
		}
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer st.Close()
	b, err := st.Backup(ctx)
	if err != nil {
		return err
	}
	return b.Write(out)
}

// restore checks a backup and leaves it for the next start of the server. So it
// works the same in a container and without one.
func restore(ctx context.Context, c config, in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	b, err := checkBackup(ctx, c, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.restoreFile(), raw, 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, `The backup is complete and the master key fits.
Made: %s, records: %d

Nothing has changed yet. When the server starts again, for example with
  systemctl restart hidvedo
this backup replaces ALL data in HídVédő. The state before is kept in a file
in %s. Tunnels keep running; what differs from WireGuard is then shown on the
page. Everybody has to log in again.

To cancel, delete %s before that.
`, b.At().Format("2006-01-02 15:04 MST"), b.Size(), c.dataDir, c.restoreFile())
	return err
}
