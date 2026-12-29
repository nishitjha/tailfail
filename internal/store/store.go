package store

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

var (
	ErrDuplicatePublicKey = errors.New("public key already registered")
	ErrClientHasDevice    = errors.New("client already has a device")
	ErrNoAvailableIP      = errors.New("no available VPN IP")
	ErrUnknownToken       = errors.New("unknown token")
)

type Device struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	PublicKey      string `json:"public_key"`
	VPNIP          string `json:"vpn_ip"`
	ClientID       *int64 `json:"client_id,omitempty"`
	LocalEndpoint  string `json:"local_endpoint"`
	PublicEndpoint string `json:"public_endpoint"`
	LastSeen       string `json:"last_seen"`
}

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) SetClientToken(name, tokenHash string) error {
	_, err := s.db.Exec(`
		INSERT INTO clients (name, token_hash) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET token_hash = excluded.token_hash
	`, name, tokenHash)
	return err
}

func (s *Store) ClientIDForToken(tokenHash string) (int64, error) {
	var id int64
	err := s.db.QueryRow("SELECT id FROM clients WHERE token_hash = ?", tokenHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnknownToken
	}
	return id, err
}

func (s *Store) RegisterDevice(clientID int64, name, publicKey string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return Device{}, err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM devices WHERE public_key = ?)", publicKey).Scan(&exists); err != nil {
		return Device{}, err
	}
	if exists != 0 {
		return Device{}, ErrDuplicatePublicKey
	}

	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM devices WHERE client_id = ?)", clientID).Scan(&exists); err != nil {
		return Device{}, err
	}
	if exists != 0 {
		return Device{}, ErrClientHasDevice
	}

	rows, err := tx.Query("SELECT vpn_ip FROM devices")
	if err != nil {
		return Device{}, err
	}
	usedIPs := make(map[string]struct{})
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			_ = rows.Close()
			return Device{}, err
		}
		usedIPs[ip] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return Device{}, err
	}
	if err := rows.Close(); err != nil {
		return Device{}, err
	}

	var vpnIP string
	for i := 1; i <= 254; i++ {
		candidate := fmt.Sprintf("100.64.0.%d", i)
		if _, used := usedIPs[candidate]; !used {
			vpnIP = candidate
			break
		}
	}
	if vpnIP == "" {
		return Device{}, ErrNoAvailableIP
	}

	result, err := tx.Exec(
		"INSERT INTO devices (client_id, name, public_key, vpn_ip) VALUES (?, ?, ?, ?) ON CONFLICT(public_key) DO NOTHING",
		clientID, name, publicKey, vpnIP,
	)
	if err != nil {
		return Device{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return Device{}, err
	}
	if count == 0 {
		return Device{}, ErrDuplicatePublicKey
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Device{}, err
	}
	if err := tx.Commit(); err != nil {
		return Device{}, err
	}
	return Device{ID: id, Name: name, PublicKey: publicKey, VPNIP: vpnIP, ClientID: &clientID}, nil
}

func (s *Store) ListDevices() ([]Device, error) {
	rows, err := s.db.Query(`
		SELECT id, name, public_key, vpn_ip, client_id, local_endpoint, public_endpoint, last_seen
		FROM devices
		ORDER BY id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	devices := make([]Device, 0)
	for rows.Next() {
		var device Device
		var clientID sql.NullInt64
		if err := rows.Scan(
			&device.ID,
			&device.Name,
			&device.PublicKey,
			&device.VPNIP,
			&clientID,
			&device.LocalEndpoint,
			&device.PublicEndpoint,
			&device.LastSeen,
		); err != nil {
			return nil, err
		}
		if clientID.Valid {
			device.ClientID = &clientID.Int64
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return devices, nil
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY
		)
	`); err != nil {
		return err
	}

	files, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		version := file.Name()
		migration, err := migrations.ReadFile("migrations/" + version)
		if err != nil {
			return err
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		var applied int
		err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?)", version).Scan(&applied)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if applied != 0 {
			_ = tx.Rollback()
			continue
		}
		if _, err := tx.Exec(string(migration)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations (version) VALUES (?)", version); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
